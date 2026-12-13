#!/usr/bin/env python3
"""Export a pinned universal macOS engine from immutable source inputs."""
import argparse
import fcntl
import filecmp
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

NOTICES = 'THIRD_PARTY_NOTICES.html'
# The companion storage contract both clients test against, shipped with the
# engine so the app reads the fixtures of the revision it links.
FIXTURES = Path('crates/lpm-env-companion/tests/fixtures')
BUNDLED_FIXTURES = Path('fixtures/companion')
LICENSE_FILE_PREFIXES = ('LICENSE', 'LICENCE', 'COPYING', 'COPYRIGHT', 'NOTICE', 'UNLICENSE')
CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index'
# `cargo tree --prefix none --format {p}` names a source only off crates.io, and ends a repeat in ` (*)`.
CARGO_TREE_LINE = re.compile(r'(?P<name>\S+) v(?P<version>\S+)(?: \((?P<source>.+)\))?')
CARGO_TREE_REPEAT = ' (*)'


def file_hash(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(256 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def engine_crates(root):
    """The crate directories the engine builds from, relative to root: lpm-env-ffi, every path dependency it
    reaches, build and target-specific ones included, and every directory a `[patch]` puts in place of a
    package the engine reaches, directly or through other packages."""
    workspace = tomllib.loads((root / 'Cargo.toml').read_text())
    shared = workspace.get('workspace', {}).get('dependencies', {})
    patched = {
        spec.get('package', name): spec['path']
        for source in workspace.get('patch', {}).values()
        for name, spec in source.items()
        if isinstance(spec, dict) and 'path' in spec
    }
    # Cargo.lock lists the normal and build dependencies of each package outside the workspace, so it gives
    # what a patched package is reached through. It is read only when a patch could be reached.
    locked = None

    def inside(name, path):
        path = Path(os.path.normpath(path))
        if path.is_absolute() or path.parts[:1] == ('..',):
            raise RuntimeError('Engine dependency outside the repository: ' + name)
        return path

    found = set()
    reached = set()
    pending = [Path('crates/lpm-env-ffi')]
    while pending:
        crate = pending.pop()
        if crate in found:
            continue
        found.add(crate)
        manifest = tomllib.loads((root / crate / 'Cargo.toml').read_text())
        for table in [manifest, *manifest.get('target', {}).values()]:
            for kind in ['dependencies', 'build-dependencies']:
                for name, spec in table.get(kind, {}).items():
                    base = crate
                    if isinstance(spec, dict) and spec.get('workspace'):
                        spec, base = shared.get(name), Path()
                    if isinstance(spec, dict) and 'path' in spec:
                        pending.append(inside(name, base / spec['path']))
                        continue
                    if not patched:
                        continue
                    if locked is None:
                        locked = {}
                        for entry in tomllib.loads((root / 'Cargo.lock').read_text()).get('package', []):
                            locked.setdefault(entry['name'], set()).update(dependency.split()[0] for dependency in entry.get('dependencies', []))
                    packages = [spec.get('package', name) if isinstance(spec, dict) else name]
                    while packages:
                        package = packages.pop()
                        if package in reached:
                            continue
                        reached.add(package)
                        if package in patched:
                            pending.append(inside(package, patched[package]))
                        else:
                            packages.extend(locked.get(package, ()))
    return sorted(found)


def fixture_paths(root):
    directory = root / FIXTURES
    return sorted(path for path in directory.glob('*.json') if path.is_file()) if directory.is_dir() else []


def source_hashes(root):
    inputs = [root / 'Cargo.toml', root / 'Cargo.lock', root / 'scripts/export-env-engine.py']
    inputs += [path for path in [root / '.cargo/config.toml', root / 'rust-toolchain.toml'] if path.is_file()]
    for crate in engine_crates(root):
        inputs += sorted(path for path in (root / crate).rglob('*') if path.is_file())
    inputs += fixture_paths(root)
    return {str(path.relative_to(root)): file_hash(path) for path in inputs}


def header_abi_version(root):
    header = (root / 'crates/lpm-env-ffi/include/lpm_env.h').read_text()
    for line in header.splitlines():
        fields = line.split()
        if fields[:2] == ['#define', 'LPM_ENV_ABI_VERSION'] and len(fields) == 3 and fields[2].isdigit():
            return int(fields[2])
    raise RuntimeError('lpm_env.h does not define LPM_ENV_ABI_VERSION')


def pinned_toolchain(root):
    """The exact Rust release that rust-toolchain.toml pins, which builds the engine and goes in its provenance."""
    try:
        channel = tomllib.loads((root / 'rust-toolchain.toml').read_text())['toolchain']['channel']
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
        channel = None
    if not isinstance(channel, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', channel):
        raise RuntimeError('rust-toolchain.toml must pin an exact Rust release, such as channel = "1.99.1"')
    return channel


def toolchain_identity(toolchain, env):
    """The sysroot, host and commit of the rustc that toolchain names."""
    sysroot = Path(subprocess.check_output(['rustc', '+' + toolchain, '--print', 'sysroot'], env=env, text=True).strip())
    fields = dict(line.split(': ', 1) for line in subprocess.check_output(['rustc', '+' + toolchain, '-vV'], env=env, text=True).splitlines() if ': ' in line)
    if not fields.get('host') or not re.fullmatch(r'[0-9a-f]{40}', fields.get('commit-hash', '')):
        raise RuntimeError('rustc -vV must name the host and the commit the toolchain was built from')
    return sysroot, fields['host'], fields['commit-hash']


def local_paths_in(library, directories):
    """Each of directories that library names, as a directory: a path under it in a panic location or a string."""
    contents = library.read_bytes()
    return [directory for directory in directories if (directory.rstrip('/') + '/').encode() in contents]


def built_package(packages_by_release, line):
    """The package a `cargo tree` line names. Cargo prints no source for a crates.io
    package, prints a path package's directory, and prints any other source, so the
    source tells a patched crate from the release it replaces. A line that matches no
    package, or more than one, stops the export."""
    name, version, source = line['name'], line['version'], line['source']

    def named(package):
        if source is None:
            return package['source'] == CRATES_IO
        if source.startswith('/'):
            return package['source'] is None and Path(package['manifest_path']).parent == Path(source)
        return package['source'] not in {None, CRATES_IO}

    candidates = [package for package in packages_by_release.get((name, version), []) if named(package)]
    if len(candidates) != 1:
        raise RuntimeError('`cargo tree` lists ' + name + ' ' + version + (' from ' + source if source else '') + ', which `cargo metadata` does not name exactly once')
    return candidates[0]


def linked_packages(metadata_by_target, trees_by_target):
    """The packages linked into lpm-env-ffi for any of the targets: those each target's
    `cargo tree` lists for building lpm-env-ffi alone, other than workspace members.
    `cargo metadata` resolves features for the whole workspace, so its graph can reach
    crates the engine's own build leaves out; it only supplies each package's details.
    Code a build script or proc macro copies in from another crate is no dependency the
    tree shows: its notice belongs in a `*NOTICE*` file beside the engine's header."""
    linked = {}
    for metadata, tree in zip(metadata_by_target, trees_by_target, strict=True):
        packages_by_release = {}
        for package in metadata['packages']:
            packages_by_release.setdefault((package['name'], package['version']), []).append(package)
        workspace = set(metadata['workspace_members'])
        texts = tree.splitlines()
        if not texts:
            raise RuntimeError('`cargo tree` listed nothing for lpm-env-ffi')
        for index, text in enumerate(texts):
            line = CARGO_TREE_LINE.fullmatch(text.removesuffix(CARGO_TREE_REPEAT))
            if line is None:
                raise RuntimeError('Unexpected `cargo tree` line: ' + text)
            package = built_package(packages_by_release, line)
            if index == 0 and (package['name'] != 'lpm-env-ffi' or package['id'] not in workspace):
                raise RuntimeError('`cargo tree` starts at ' + text + ' instead of lpm-env-ffi')
            if package['id'] not in workspace:
                linked[package['id']] = package
    return sorted(linked.values(), key=lambda package: (package['name'], package['version'], package['id']))


def normalized(data):
    text = data.decode('utf-8', errors='replace').replace('\r\n', '\n').replace('\r', '\n')
    return '\n'.join(line.rstrip() for line in text.split('\n')).strip('\n')


def is_apache_license(text):
    return re.match(r'\s*Apache License\s+Version 2\.0', text) is not None


def license_texts(package, mit_text):
    """The license, copyright and notice files a package ships. A package that may
    be used under MIT alone leaves out its Apache License text when it ships an MIT
    one. One that ships none and offers MIT gets the MIT text in its authors' name;
    any other fails, to be reviewed."""
    directory = Path(package['manifest_path']).parent
    paths = {path for path in directory.iterdir() if path.is_file() and path.name.upper().startswith(LICENSE_FILE_PREFIXES)}
    if package.get('license_file'):
        paths.add(directory / package['license_file'])
    texts = [normalized(path.read_bytes()) for path in sorted(paths, key=lambda path: path.name)]
    expression = package.get('license') or ''
    terms = set(re.findall(r'[A-Za-z0-9.+-]+', expression)) - {'OR', 'AND', 'WITH'}
    mit_alone = 'MIT' in terms and 'AND' not in expression.split()
    if mit_alone and any('Permission is hereby granted' in text for text in texts):
        texts = [text for text in texts if not is_apache_license(text)]
    if texts:
        return texts
    if 'MIT' in terms:
        holders = ', '.join(package.get('authors') or []) or 'the ' + package['name'] + ' authors'
        return [normalized(mit_text.replace('<year> <copyright holders>', holders).encode())]
    raise RuntimeError(package['name'] + ' ' + package['version'] + ' ships no license text; review its license and add its notice')


def third_party_notices(packages, mit_text, data_notices, std_notice):
    """One HTML document of the notices for everything the engine links: each crate
    with the license texts it ships, each distinct text written once, the data
    files' notices, and the Rust standard library's own notices."""
    body = re.search(r'<body>(.*)</body>', std_notice, re.DOTALL | re.IGNORECASE)
    if body is None:
        raise RuntimeError('The Rust standard library notices have no body')
    numbers = {}
    items = []
    for package in packages:
        texts = [numbers.setdefault(text, len(numbers) + 1) for text in license_texts(package, mit_text)]
        name, version = html.escape(package['name']), html.escape(package['version'])
        if package['source'] in {None, CRATES_IO}:
            origin = 'https://crates.io/crates/' + name + '/' + version + (' with changes by LPM' if package['source'] is None else '')
        else:
            origin = html.escape(package['source'])
        items.append(
            '<li><b>' + name + '</b> ' + version + ', ' + html.escape(package.get('license') or 'see its texts')
            + ', source ' + origin
            + ', texts ' + ', '.join('<a href="#text-' + str(number) + '">' + str(number) + '</a>' for number in texts) + '</li>')
    parts = [
        '<!DOCTYPE html>\n<html>\n<head>\n<meta charset="UTF-8">\n<title>Third-party notices for the LPM env engine</title>\n</head>\n<body>',
        '<h1>Third-party notices for the LPM env engine</h1>',
        '<h2>Rust crates</h2>',
        '<ul>\n' + '\n'.join(items) + '\n</ul>',
        '<h2>Crate license texts</h2>',
    ]
    for text, number in numbers.items():
        parts.append('<h3 id="text-' + str(number) + '">' + str(number) + '</h3>\n<pre>' + html.escape(text) + '</pre>')
    if data_notices:
        parts.append('<h2>Data</h2>')
        parts += ['<pre>' + html.escape(normalized(text)) + '</pre>' for text in data_notices]
    parts += ['<h2>The Rust standard library</h2>', body.group(1).strip(), '</body>\n</html>\n']
    return '\n'.join(parts)


def capture(root, paths, frozen):
    """Make frozen hold exactly the files root has at paths.

    Cargo rebuilds a crate when a source is newer than its last build, and a
    fresh checkout's files are all new. A file whose bytes frozen already
    holds is therefore left alone, time included, and a changed file is
    written anew, which gives it the time of this capture.
    """
    wanted = {}
    for raw in paths:
        if raw:
            relative = Path(os.fsdecode(raw))
            if (root / relative).is_file():
                wanted[relative] = root / relative
    frozen.mkdir(parents=True, exist_ok=True)
    for directory, directories, names in os.walk(frozen, topdown=False):
        for path in [Path(directory) / name for name in names + directories]:
            if path.is_symlink() or (path.is_file() and path.relative_to(frozen) not in wanted):
                path.unlink()
            elif path.is_dir() and not any(path.iterdir()):
                path.rmdir()
    for relative, source in wanted.items():
        destination = frozen / relative
        if not destination.is_file() or not filecmp.cmp(source, destination, shallow=False):
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        shutil.copymode(source, destination)


def export(root, target_dir, output):
    target_dir = target_dir.resolve() / 'env-engine-export'
    target_dir.mkdir(parents=True, exist_ok=True)
    with (target_dir / 'export.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return export_locked(root, target_dir, output)


def export_locked(root, target_dir, output):
    target_dir = target_dir.resolve()
    output = output.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() and any(path.name not in {'LPMEnv.xcframework', 'provenance.json', NOTICES, BUNDLED_FIXTURES.parts[0]} for path in output.iterdir()):
        raise RuntimeError('Output contains files outside the engine bundle')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    recorded_sources = source_hashes(root)
    for relative, digest in recorded_sources.items():
        try:
            committed = subprocess.check_output(['git', 'show', revision + ':' + relative], cwd=root, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as error:
            raise RuntimeError('Engine inputs do not match the recorded revision: ' + relative) from error
        if hashlib.sha256(committed).hexdigest() != digest:
            raise RuntimeError('Engine inputs do not match the recorded revision: ' + relative)
    paths = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=root).split(b'\0')
    targets = ['aarch64-apple-darwin', 'x86_64-apple-darwin']
    with tempfile.TemporaryDirectory(prefix='.lpm-env-export-', dir=output.parent) as publication:
        # The compiler flags name this directory, and Cargo rebuilds every crate when they change, so each
        # export into a target builds in the same place. The lock on the target keeps it to one export.
        frozen = target_dir / 'source'
        capture(root, paths, frozen)
        sources = source_hashes(frozen)
        if source_hashes(root) != sources:
            raise RuntimeError('Engine sources changed during capture')
        abi_version = header_abi_version(frozen)
        toolchain = pinned_toolchain(frozen)
        env = {key: value for key, value in os.environ.items() if key in {
            'PATH', 'HOME', 'TMPDIR', 'CARGO_HOME', 'RUSTUP_HOME', 'DEVELOPER_DIR', 'SDKROOT',
        }}
        sysroot, host, commit = toolchain_identity(toolchain, env)
        cargo_home = Path(env.get('CARGO_HOME', str(Path.home() / '.cargo')))
        if not cargo_home.is_absolute():
            cargo_home = frozen / cargo_home
        # Cargo names sources under its home as given, which a symlink, such as macOS's /tmp, keeps apart from the resolved path.
        homes = dict.fromkeys([str(cargo_home.resolve()), str(cargo_home)])
        # A toolchain with its library sources installed (rust-src) makes rustc write their local path in place of
        # /rustc/<commit>, the path the standard library was built with; mapped back, both build the same library.
        library_sources = sysroot / 'lib/rustlib/src/rust'
        flags = ['--remap-path-prefix=' + str(frozen) + '=/lpm-rust-client'] + ['--remap-path-prefix=' + home + '=/lpm-cargo' for home in homes]
        flags += ['--remap-path-prefix=' + path + '=/rustc/' + commit for path in dict.fromkeys([str(library_sources.resolve()), str(library_sources)])]
        env.update(CARGO_TARGET_DIR=str(target_dir), CARGO_INCREMENTAL='0', ZERO_AR_DATE='1', CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
        for target in targets:
            if shutil.disk_usage(target_dir).free < 10 * 1024**3:
                raise RuntimeError('At least 10 GiB free is required on the Cargo target volume')
            subprocess.run(['cargo', '+' + toolchain, 'build', '--locked', '--release', '-p', 'lpm-env-ffi', '--target', target], cwd=frozen, env=env, check=True)
        staging = Path(publication) / 'bundle'
        staging.mkdir()
        library = Path(publication) / 'libLPMEnv.a'
        artifact = staging / 'LPMEnv.xcframework'
        subprocess.run(['lipo', '-create', *[str(target_dir / target / 'release/liblpm_env_ffi.a') for target in targets], '-output', str(library)], env=env, check=True)
        objcopy = sysroot / 'lib/rustlib' / host / 'bin/llvm-objcopy'
        subprocess.run([str(objcopy), '--strip-debug', '--enable-deterministic-archives', '--remove-section=__LLVM,__bitcode', '--remove-section=__LLVM,__cmdline', str(library)], env=env, check=True)
        home = Path.home()
        local = [str(target_dir), *homes, *dict.fromkeys([str(sysroot.resolve()), str(sysroot)]),
                 *(dict.fromkeys([str(home.resolve()), str(home)]) if len(home.resolve().parts) > 1 else [])]
        if leaked := local_paths_in(library, list(dict.fromkeys(local))):
            raise RuntimeError('The engine library names a local path, so another computer could never rebuild it: ' + ', '.join(leaked))
        subprocess.run(['xcodebuild', '-create-xcframework', '-library', str(library), '-headers', str(frozen / 'crates/lpm-env-ffi/include'), '-output', str(artifact)], env=env, check=True)
        files = {str(path.relative_to(staging)): file_hash(path) for path in artifact.rglob('*') if path.is_file()}
        # Metadata resolves every workspace package, beyond what building lpm-env-ffi fetched, so only the tree runs offline.
        # The tree leaves out proc macros, which only run while compiling; one it marks matches no package and stops the export.
        metadata = [json.loads(subprocess.check_output(['cargo', '+' + toolchain, 'metadata', '--locked', '--format-version', '1', '--filter-platform', target], cwd=frozen, env=env)) for target in targets]
        trees = [subprocess.check_output(['cargo', '+' + toolchain, 'tree', '--locked', '--offline', '-p', 'lpm-env-ffi', '--target', target, '--edges', 'normal,no-proc-macro', '--prefix', 'none', '--format', '{p}', '--color', 'never'],
                                         cwd=frozen, env=env, text=True) for target in targets]
        licenses = sysroot / 'share/doc/rust'
        notices = third_party_notices(
            linked_packages(metadata, trees),
            (licenses / 'licenses/MIT.txt').read_text(),
            [path.read_bytes() for path in sorted((frozen / 'crates/lpm-env-ffi/include').glob('*NOTICE*'))],
            (licenses / 'COPYRIGHT-library.html').read_text(),
        )
        (staging / NOTICES).write_text(notices)
        fixtures = {}
        for fixture in fixture_paths(frozen):
            bundled = staging / BUNDLED_FIXTURES / fixture.name
            bundled.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fixture, bundled)
            fixtures[str(BUNDLED_FIXTURES / fixture.name)] = file_hash(bundled)
        provenance = dict(abiVersion=abi_version, toolchain=toolchain, targets=targets, repository='https://github.com/lpm-dev/rust-client', revision=revision, sources=sources, artifacts=files, notices=file_hash(staging / NOTICES), fixtures=fixtures)
        (staging / 'provenance.json').write_text(json.dumps(provenance, indent=2, sort_keys=True) + '\n')
        if source_hashes(root) != sources or subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() != revision:
            raise RuntimeError('Engine sources changed during export')
        backup = Path(publication) / 'previous'
        if output.exists():
            os.replace(output, backup)
        try:
            os.replace(staging, output)
        except BaseException:
            if backup.exists():
                os.replace(backup, output)
            raise
    print('Exported ' + str(output / 'LPMEnv.xcframework'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    export(Path(__file__).resolve().parents[1], args.target_dir, args.output)


if __name__ == '__main__':
    main()
