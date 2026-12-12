#!/usr/bin/env python3
"""Extract a downloaded artifact archive into a new directory.

Refuses an archive with any entry that could land outside the directory or
overwrite another entry, and creates nothing when it refuses. Python's
zipfile is used because runner images don't promise Info-ZIP's zipinfo and
unzip: the Windows image dropped zipinfo with Git for Windows 2.56.1.windows.2.

usage: extract-verified-zip.py <archive> <new-output-directory>
"""
import os
import re
import sys
import zipfile

# An absolute path, a drive letter, a `..` component, or a backslash, which
# Windows reads as a separator.
UNSAFE = re.compile(r'^/|^[A-Za-z]:|(^|/)\.\.(/|$)|\\')


def problems(names):
    """Why an archive with these entry names must not be extracted."""
    found = [f'the archive holds the unsafe path {name}' for name in names if UNSAFE.search(name)]
    seen = set()
    for name in names:
        if name in seen:
            found.append(f'the archive names {name} more than once')
        seen.add(name)
    return found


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
        # On Windows zipfile reads a backslash in a name as /, so the names
        # are checked as the archive stores them.
        found = problems([entry.orig_filename for entry in archive.infolist()])
        if found:
            print('\n'.join(found), file=sys.stderr)
            return 1
        os.mkdir(output)
        archive.extractall(output)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
