import contextlib
import importlib.util
import io
import os
import stat
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('extract_verified_zip', ROOT / 'scripts/ci/extract-verified-zip.py')
extract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extract)


def archive_with(directory, *entries):
    """An archive holding each entry under exactly the given name: on
    Windows, zipfile would otherwise store a backslash as /."""
    path = Path(directory, 'artifact.zip')
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        with zipfile.ZipFile(path, 'w') as archive:
            for name, content in entries:
                info = zipfile.ZipInfo(name)
                info.filename = name
                archive.writestr(info, content)
    return path


def run(*arguments):
    with contextlib.redirect_stderr(io.StringIO()) as errors:
        status = extract.main(list(arguments))
    return status, errors.getvalue()


class ProblemTests(unittest.TestCase):
    def test_ordinary_relative_paths_are_safe(self):
        self.assertEqual(extract.problems(['value.txt', 'nested/deeper/other.txt', 'nested/', 'dots..in.name',
                                           'console.txt', 'nulls/value.txt', 'com10.txt']), [])

    def test_every_path_that_could_leave_the_directory_is_refused(self):
        for name in ('/absolute.txt', '../escape.txt', 'nested/../../escape.txt', 'nested/..', 'back\\slash.txt',
                     'C:/drive.txt', 'c:drive.txt'):
            self.assertNotEqual(extract.problems([name]), [], name)

    def test_every_name_windows_would_change_or_treat_specially_is_refused(self):
        for name in ('value.txt:stream', 'name.', 'name ', 'nested./value.txt', 'CON', 'con.txt', 'nested/NUL.tar.gz',
                     'COM1', 'lpt9.log', 'aux', 'prn.txt', 'control\x01.txt', './value.txt', 'nested//value.txt', ''):
            self.assertNotEqual(extract.problems([name]), [], repr(name))

    def test_characters_windows_forbids_in_names_are_refused(self):
        for name in ('less<than.txt', 'more>than.txt', 'pipe|.txt', 'quote".txt', 'what?.txt', 'star*.txt', 'del\x7f.txt'):
            self.assertNotEqual(extract.problems([name]), [], repr(name))

    def test_a_path_named_twice_is_refused(self):
        self.assertEqual(extract.problems(['same.txt', 'other.txt', 'same.txt']),
                         ["the archive names 'same.txt' more than once"])

    def test_names_differing_only_in_case_are_one_path_on_macos_and_windows(self):
        self.assertEqual(extract.problems(['value.txt', 'VALUE.txt']),
                         ["the archive names 'VALUE.txt' and 'value.txt', one path on a disk that ignores case"])
        self.assertNotEqual(extract.problems(['nested/value.txt', 'NESTED/other.txt', 'nested']), [])

    def test_a_path_used_as_both_file_and_directory_is_refused(self):
        self.assertEqual(extract.problems(['folder', 'folder/value.txt']),
                         ["the archive uses 'folder' as both a file and a directory"])
        self.assertEqual(extract.problems(['folder/', 'folder/value.txt']), [])


def entry(name, decoded=None, mode=0o100644, system=3):
    return SimpleNamespace(orig_filename=name, filename=name if decoded is None else decoded,
                           external_attr=mode << 16, create_system=system)


class EntryProblemTests(unittest.TestCase):
    def test_regular_files_and_directories_from_any_system_are_fine(self):
        self.assertEqual(extract.entry_problems([entry('value.txt'), entry('nested/', mode=0o40755),
                                                 entry('windows.txt', mode=0, system=0)]), [])

    def test_symlinks_and_other_special_entries_are_refused(self):
        for mode in (stat.S_IFLNK | 0o777, stat.S_IFIFO | 0o644, stat.S_IFCHR | 0o644):
            self.assertEqual(extract.entry_problems([entry('special', mode=mode)]),
                             ["the archive holds 'special', which is not a regular file or directory"], oct(mode))

    def test_an_entry_whose_stored_and_decoded_names_differ_is_refused(self):
        # Python 3.14 takes an entry's name from its Unicode path field when
        # it has one, while the checks read the stored name.
        self.assertEqual(extract.entry_problems([entry('innocent.txt', decoded='../escape.txt')]),
                         ["the archive names 'innocent.txt' two ways: also '../escape.txt'"])


class MainTests(unittest.TestCase):
    def test_a_safe_archive_is_extracted_into_a_new_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = archive_with(directory, ('value.txt', 'verified'), ('nested/deeper/other.txt', 'also'))
            output = Path(directory, 'output')
            self.assertEqual(run(str(archive), str(output)), (0, ''))
            self.assertEqual(Path(output, 'value.txt').read_text(), 'verified')
            self.assertEqual(Path(output, 'nested/deeper/other.txt').read_text(), 'also')

    def test_an_unsafe_archive_creates_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = archive_with(directory, ('fine.txt', 'x'), ('../escape.txt', 'x'))
            output = Path(directory, 'output')
            status, errors = run(str(archive), str(output))
            self.assertEqual(status, 1)
            self.assertIn(repr('../escape.txt'), errors)
            self.assertFalse(output.exists())
            self.assertFalse(Path(directory, 'escape.txt').exists())

    def test_a_backslash_is_refused_even_where_zipfile_reads_it_as_a_separator(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = archive_with(directory, ('..\\..\\escape.txt', 'x'), ('back\\slash.txt', 'x'))
            output = Path(directory, 'output')
            # zipfile turns os.sep into / when it reads a name, as on Windows.
            with patch.object(zipfile.os, 'sep', '\\'):
                status, errors = run(str(archive), str(output))
            self.assertEqual(status, 1)
            self.assertIn(repr('back\\slash.txt'), errors)
            self.assertFalse(output.exists())

    def test_an_archive_holding_a_symlink_is_refused_whole(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'artifact.zip')
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('value.txt', 'fine')
                link = zipfile.ZipInfo('link')
                link.create_system = 3
                link.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(link, '/etc/passwd')
            output = Path(directory, 'output')
            status, errors = run(str(path), str(output))
            self.assertEqual(status, 1)
            self.assertIn("'link', which is not a regular file or directory", errors)
            self.assertFalse(output.exists())

    def test_an_archive_that_fails_while_extracting_leaves_nothing_behind(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'artifact.zip')
            with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_STORED) as archive:
                archive.writestr('first.txt', 'fine')
                archive.writestr('second.txt', 'CORRUPTME')
            data = path.read_bytes()
            path.write_bytes(data.replace(b'CORRUPTME', b'CORRUPTED', 1))
            output = Path(directory, 'output')
            status, errors = run(str(path), str(output))
            self.assertEqual(status, 1)
            self.assertIn('second.txt', errors)
            self.assertFalse(output.exists(), 'a failed extraction must not block the next try')

    def test_an_empty_archive_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = archive_with(directory)
            output = Path(directory, 'output')
            self.assertEqual(run(str(archive), str(output)), (1, 'the archive holds nothing\n'))
            self.assertFalse(output.exists())

    def test_a_newline_in_a_name_cannot_start_a_line_in_the_log(self):
        for names in (['bad\n::error::forged'], ['dup\n::warning::x', 'dup\n::warning::x']):
            for problem in extract.problems(names):
                self.assertNotIn('\n', problem, names)

    @unittest.skipUnless(os.name == 'posix', 'Windows keeps no Unix permission bits')
    def test_permission_bits_come_back_as_unzip_restored_them_but_never_setuid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'artifact.zip')
            with zipfile.ZipFile(path, 'w') as archive:
                for name, mode in (('tool', 0o755), ('state.json', 0o600), ('setuid', 0o4755), ('plain.txt', 0)):
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = ((stat.S_IFREG | mode) << 16) if mode else 0
                    archive.writestr(info, 'x')
            output = Path(directory, 'output')
            self.assertEqual(run(str(path), str(output)), (0, ''))
            modes = {name: stat.S_IMODE(os.stat(output / name).st_mode) for name in ('tool', 'state.json', 'setuid')}
            self.assertEqual(modes, {'tool': 0o755, 'state.json': 0o600, 'setuid': 0o755})
            self.assertFalse(os.stat(output / 'plain.txt').st_mode & 0o111, 'an entry without modes gets the default')

    def test_an_existing_output_directory_is_never_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = archive_with(directory, ('value.txt', 'verified'))
            output = Path(directory, 'output')
            output.mkdir()
            status, errors = run(str(archive), str(output))
            self.assertEqual(status, 1)
            self.assertIn('already exists', errors)

    def test_a_file_that_is_not_a_zip_archive_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory, 'artifact.zip')
            archive.write_bytes(b'not a zip archive')
            status, errors = run(str(archive), str(Path(directory, 'output')))
            self.assertEqual(status, 1)
            self.assertIn('not a zip archive', errors)
            self.assertFalse(Path(directory, 'output').exists())

    def test_it_takes_exactly_an_archive_and_an_output_directory(self):
        for arguments in ([], ['only-one'], ['a', 'b', 'c']):
            self.assertEqual(run(*arguments)[0], 2, arguments)


if __name__ == '__main__':
    unittest.main()
