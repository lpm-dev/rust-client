#!/usr/bin/env python3
"""Extract a downloaded artifact archive into a new directory.

Refuses an archive with any entry that could land outside the directory,
that Windows would rename or treat as a device, or that would share a path
with another entry on a disk that ignores case, as macOS and Windows runners
do. It creates nothing when it refuses, and removes what it created when
extraction fails. Python's zipfile is used because runner images don't
promise Info-ZIP's zipinfo and unzip: the Windows image dropped zipinfo with
Git for Windows 2.56.1.windows.2.

Like unzip, it restores the permission bits an entry recorded on Unix, but
never setuid, setgid or sticky bits, and it refuses symlinks.

usage: extract-verified-zip.py <archive> <new-output-directory>
"""
import os
import re
import shutil
import stat
import sys
import zipfile

# A backslash, which Windows reads as a separator; a colon, a drive letter
# or alternate data stream; the other characters Windows forbids in names;
# control characters.
UNSAFE_CHARACTER = re.compile(r'[\\:<>|"?*\x00-\x1f\x7f]')
UNIX = 3
# Windows opens these as devices, whatever their extension.
RESERVED = re.compile(r'^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(\..*)?$', re.IGNORECASE)


def name_problem(name):
    """Why one entry name is unsafe, or None."""
    if name.startswith('/'):
        return f'the archive holds the absolute path {name!r}'
    if UNSAFE_CHARACTER.search(name):
        return f'the archive holds the unsafe path {name!r}'
    parts = name[:-1].split('/') if name.endswith('/') else name.split('/')
    for part in parts:
        if part in ('', '.', '..'):
            return f'the archive holds the unsafe path {name!r}'
        if part.endswith(('.', ' ')):
            return f'the archive holds {name!r}, which Windows would rename'
        if RESERVED.match(part):
            return f'the archive holds {name!r}, which Windows opens as a device'
    return None


def problems(names):
    """Why an archive with these entry names must not be extracted."""
    found = [problem for problem in map(name_problem, names) if problem]
    if found:
        return found
    seen, files, directories = {}, set(), set()
    for name in names:
        is_directory = name.endswith('/')
        key = name.rstrip('/').casefold()
        if key in seen:
            first = seen[key]
            found.append(f'the archive names {name!r} more than once' if first == name else
                         f'the archive names {name!r} and {first!r}, one path on a disk that ignores case')
            continue
        seen[key] = name
        parts = key.split('/')
        directories.update('/'.join(parts[:depth]) for depth in range(1, len(parts)))
        (directories if is_directory else files).add(key)
    for key in sorted(files & directories):
        found.append(f'the archive uses {seen[key].rstrip("/")!r} as both a file and a directory')
    return found


def entry_problems(entries):
    """Why entries must not be extracted beyond their names: a symlink or
    other special file, or a name that zipfile reads differently from the
    stored one the checks saw (a Unicode path field, since Python 3.14)."""
    found = []
    for entry in entries:
        if entry.filename != entry.orig_filename:
            found.append(f'the archive names {entry.orig_filename!r} two ways: also {entry.filename!r}')
        kind = stat.S_IFMT(entry.external_attr >> 16) if entry.create_system == UNIX else 0
        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
            found.append(f'the archive holds {entry.orig_filename!r}, which is not a regular file or directory')
    return found


def extract(archive, entries, output):
    """Write each entry under `output`, never over an existing file, and
    remove `output` if anything fails."""
    os.mkdir(output)
    try:
        root = os.path.realpath(output)
        for entry in entries:
            name = entry.orig_filename
            target = os.path.join(output, *name.rstrip('/').split('/'))
            if not os.path.realpath(target).startswith(root + os.sep):
                raise ValueError(f'{name!r} would land outside {output}')
            if name.endswith('/'):
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with archive.open(entry) as source, open(target, 'xb') as destination:
                shutil.copyfileobj(source, destination, 1 << 20)
            mode = stat.S_IMODE(entry.external_attr >> 16) & 0o777
            if entry.create_system == UNIX and mode and os.name == 'posix':
                os.chmod(target, mode)
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise


def main(arguments):
    if len(arguments) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    archive_path, output = arguments
    if os.path.lexists(output):
        print(f'artifact output directory already exists: {output}', file=sys.stderr)
        return 1
    try:
        archive = zipfile.ZipFile(archive_path)
    except zipfile.BadZipFile:
        print(f'{archive_path} is not a zip archive', file=sys.stderr)
        return 1
    with archive:
        entries = archive.infolist()
        if not entries:
            print('the archive holds nothing', file=sys.stderr)
            return 1
        # On Windows zipfile reads a backslash in a name as /, so the names
        # are checked as the archive stores them.
        found = problems([entry.orig_filename for entry in entries]) or entry_problems(entries)
        if found:
            print('\n'.join(found), file=sys.stderr)
            return 1
        try:
            extract(archive, entries, output)
        except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError, RuntimeError) as error:
            print(f'extracting {archive_path} failed, and nothing was left behind: {error}', file=sys.stderr)
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
