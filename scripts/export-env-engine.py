#!/usr/bin/env python3
"""Export a pinned universal macOS engine or broker static library from immutable source inputs."""
import argparse
from dataclasses import dataclass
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
# env engine so the app reads the fixtures of the revision it links.
FIXTURES = Path('crates/lpm-env-companion/tests/fixtures')
BUNDLED_FIXTURES = Path('fixtures/companion')
LICENSE_FILE_PREFIXES = ('LICENSE', 'LICENCE', 'COPYING', 'COPYRIGHT', 'NOTICE', 'UNLICENSE')
CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index'
# `cargo tree --prefix none --format {p}` names a source only off crates.io, and ends a repeat in ` (*)`.
CARGO_TREE_LINE = re.compile(r'(?P<name>\S+) v(?P<version>\S+)(?: \((?P<source>.+)\))?')
CARGO_TREE_REPEAT = ' (*)'
REQUIRED_HOST = 'aarch64-apple-darwin'
TARGETS = ['aarch64-apple-darwin', 'x86_64-apple-darwin']
TARGET_TO_ARCH = {
    'aarch64-apple-darwin': 'arm64',
    'x86_64-apple-darwin': 'x86_64',
}


@dataclass(frozen=True)
class LibrarySpec:
    name: str
    crate: str
    crate_dir: Path
    staticlib_filename: str
    archive_name: str
    xcframework_name: str
    header_relpath: Path
    abi_define: str
    include_fixtures: bool
    has_c_objects: bool
    notice_title: str


LIBRARIES = {
    'LPMEnv': LibrarySpec(
        name='LPMEnv',
        crate='lpm-env-ffi',
        crate_dir=Path('crates/lpm-env-ffi'),
        staticlib_filename='liblpm_env_ffi.a',
        archive_name='libLPMEnv.a',
        xcframework_name='LPMEnv.xcframework',
        header_relpath=Path('crates/lpm-env-ffi/include/lpm_env.h'),
        abi_define='LPM_ENV_ABI_VERSION',
        include_fixtures=True,
        has_c_objects=False,
        notice_title='Third-party notices for the LPM env engine',
    ),
    'LPMAgentCore': LibrarySpec(
        name='LPMAgentCore',
        crate='lpm-agent-ffi',
        crate_dir=Path('crates/lpm-agent-ffi'),
        staticlib_filename='liblpm_agent_ffi.a',
        archive_name='libLPMAgentCore.a',
        xcframework_name='LPMAgentCore.xcframework',
        header_relpath=Path('crates/lpm-agent-ffi/include/lpm_agent_core.h'),
        abi_define='LPM_AGENT_CORE_ABI_VERSION',
        include_fixtures=False,
        has_c_objects=False,
        notice_title='Third-party notices for the LPM Vault Agent core',
    ),
    'LPMRelayCore': LibrarySpec(
        name='LPMRelayCore',
        crate='lpm-relay-ffi',
        crate_dir=Path('crates/lpm-relay-ffi'),
        staticlib_filename='liblpm_relay_ffi.a',
        archive_name='libLPMRelayCore.a',
        xcframework_name='LPMRelayCore.xcframework',
        header_relpath=Path('crates/lpm-relay-ffi/include/lpm_relay_core.h'),
        abi_define='LPM_RELAY_CORE_ABI_VERSION',
        include_fixtures=False,
        has_c_objects=True,
        notice_title='Third-party notices for the LPM Vault Relay core',
    ),
}


def library_spec(library='LPMEnv'):
    if isinstance(library, LibrarySpec):
        return library
    if library not in LIBRARIES:
        raise RuntimeError('Unknown library: ' + str(library) + ' (expected one of: ' + ', '.join(LIBRARIES) + ')')
    return LIBRARIES[library]


def file_hash(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(256 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def engine_crates(root, library='LPMEnv'):
    """The crate directories the library builds from, relative to root: the entry FFI crate,
    every path dependency it reaches, build and target-specific ones included, and every
    directory a `[patch]` puts in place of a package it reaches."""
    spec = library_spec(library)
    workspace = tomllib.loads((root / 'Cargo.toml').read_text())
    shared = workspace.get('workspace', {}).get('dependencies', {})
    patched = {
        patch_spec.get('package', name): patch_spec['path']
        for source in workspace.get('patch', {}).values()
        for name, patch_spec in source.items()
        if isinstance(patch_spec, dict) and 'path' in patch_spec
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
    pending = [spec.crate_dir]
    while pending:
        crate = pending.pop()
        if crate in found:
            continue
        found.add(crate)
        manifest = tomllib.loads((root / crate / 'Cargo.toml').read_text())
        for table in [manifest, *manifest.get('target', {}).values()]:
            for kind in ['dependencies', 'build-dependencies']:
                for name, dep_spec in table.get(kind, {}).items():
                    base = crate
                    if isinstance(dep_spec, dict) and dep_spec.get('workspace'):
                        dep_spec, base = shared.get(name), Path()
                    if isinstance(dep_spec, dict) and 'path' in dep_spec:
                        pending.append(inside(name, base / dep_spec['path']))
                        continue
                    if not patched:
                        continue
                    if locked is None:
                        locked = {}
                        for entry in tomllib.loads((root / 'Cargo.lock').read_text()).get('package', []):
                            locked.setdefault(entry['name'], set()).update(
                                dependency.split()[0] for dependency in entry.get('dependencies', [])
                            )
                    packages = [dep_spec.get('package', name) if isinstance(dep_spec, dict) else name]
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


def source_hashes(root, library='LPMEnv'):
    spec = library_spec(library)
    inputs = [root / 'Cargo.toml', root / 'Cargo.lock', root / 'scripts/export-env-engine.py']
    inputs += [path for path in [root / '.cargo/config.toml', root / 'rust-toolchain.toml'] if path.is_file()]
    for crate in engine_crates(root, spec):
        inputs += sorted(path for path in (root / crate).rglob('*') if path.is_file())
    if spec.include_fixtures:
        inputs += fixture_paths(root)
    return {str(path.relative_to(root)): file_hash(path) for path in inputs}


def header_abi_version(root, library='LPMEnv'):
    spec = library_spec(library)
    header = (root / spec.header_relpath).read_text()
    for line in header.splitlines():
        fields = line.split()
        if fields[:2] == ['#define', spec.abi_define] and len(fields) == 3:
            raw = fields[2].rstrip('uU')
            if raw.isdigit():
                return int(raw)
    raise RuntimeError(spec.header_relpath.name + ' does not define ' + spec.abi_define)


def pinned_toolchain(root):
    """The exact Rust release that rust-toolchain.toml pins, which builds the engine and goes in its provenance."""
    try:
        channel = tomllib.loads((root / 'rust-toolchain.toml').read_text())['toolchain']['channel']
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
        channel = None
    if not isinstance(channel, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', channel):
        raise RuntimeError('rust-toolchain.toml must pin an exact Rust release, such as channel = "1.99.1"')
    return channel


def full_toolchain_name(channel):
    return channel + '-' + REQUIRED_HOST


def toolchain_identity(toolchain, env):
    """The sysroot, host and commit of the rustc that toolchain names."""
    sysroot = Path(subprocess.check_output(['rustc', '+' + toolchain, '--print', 'sysroot'], env=env, text=True).strip())
    fields = dict(
        line.split(': ', 1)
        for line in subprocess.check_output(['rustc', '+' + toolchain, '-vV'], env=env, text=True).splitlines()
        if ': ' in line
    )
    if not fields.get('host') or not re.fullmatch(r'[0-9a-f]{40}', fields.get('commit-hash', '')):
        raise RuntimeError('rustc -vV must name the host and the commit the toolchain was built from')
    if fields['host'] != REQUIRED_HOST:
        raise RuntimeError('Export requires an ' + REQUIRED_HOST + ' host toolchain, got: ' + fields['host'])
    return sysroot, fields['host'], fields['commit-hash']


def query_deployment_target(toolchain, target, env):
    """Queries rustc's authoritative macOS deployment target for `target` (e.g. 11.0 / 10.12)."""
    output = subprocess.check_output(
        ['rustc', '+' + toolchain, '--print', 'deployment-target', '--target', target],
        env=env,
        text=True,
    )
    for line in output.splitlines():
        line = line.strip()
        if '=' in line:
            _, value = line.split('=', 1)
            value = value.strip()
        else:
            value = line
        if re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,2}', value):
            return value
    raise RuntimeError('rustc --print deployment-target did not return a macOS version for ' + target + ': ' + output.strip())


def normalize_os_version(version):
    """Normalizes macOS versions so `11.0` and `11.0.0` compare identically."""
    parts = [int(p) for p in version.strip().split('.')]
    while len(parts) > 2 and parts[-1] == 0:
        parts.pop()
    if len(parts) == 1:
        parts.append(0)
    return '.'.join(str(p) for p in parts)


def parse_otool_min_os(output):
    """Parses min-OS versions across every Mach-O object member in `otool -arch <arch> -l` output.

    Returns `(versions, missing_members)` where `missing_members` lists any
    archive `.o` member that emitted zero valid macOS min-OS load commands.
    """
    versions = []
    missing_members = []
    current_member = None
    current_member_versions = 0
    in_build_version = False
    in_version_min_macosx = False
    build_platform_ok = False

    def finish_member():
        nonlocal current_member, current_member_versions
        if current_member is not None and current_member_versions == 0:
            missing_members.append(current_member)
        current_member = None
        current_member_versions = 0

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not raw_line.startswith((' ', '\t')) and line.endswith(':'):
            finish_member()
            in_build_version = False
            in_version_min_macosx = False
            build_platform_ok = False
            if not line.startswith('Archive'):
                current_member = line[:-1]
            continue
        if line.startswith('Load command '):
            in_build_version = False
            in_version_min_macosx = False
            build_platform_ok = False
            continue
        if line.startswith('cmd '):
            in_build_version = line == 'cmd LC_BUILD_VERSION'
            in_version_min_macosx = line == 'cmd LC_VERSION_MIN_MACOSX'
            build_platform_ok = False
            continue
        if in_build_version:
            if line.startswith('platform '):
                platform_val = line.split()[1].upper()
                build_platform_ok = platform_val in {'1', 'MACOS'}
            elif line.startswith('minos '):
                if build_platform_ok:
                    versions.append(normalize_os_version(line.split()[1]))
                    current_member_versions += 1
                else:
                    raise RuntimeError(
                        'Unexpected non-macOS platform in LC_BUILD_VERSION for '
                        + (current_member or '<object>')
                    )
                in_build_version = False
        elif in_version_min_macosx and line.startswith('version '):
            versions.append(normalize_os_version(line.split()[1]))
            current_member_versions += 1
            in_version_min_macosx = False

    finish_member()
    return versions, missing_members


def verify_archive_min_os(library, deployment_targets, env):
    """Verifies every Mach-O object inside each slice of `library` has the exact expected min-OS."""
    for target, expected in deployment_targets.items():
        arch = TARGET_TO_ARCH[target]
        output = subprocess.check_output(['otool', '-arch', arch, '-l', str(library)], env=env, text=True)
        found, missing_members = parse_otool_min_os(output)
        if missing_members:
            raise RuntimeError(
                'Mach-O member missing minimum macOS version load command in ' + arch + ' slice: '
                + ', '.join(missing_members[:5])
            )
        if not found:
            raise RuntimeError('No Mach-O minimum macOS version load commands found in ' + arch + ' slice of ' + library.name)
        expected_norm = normalize_os_version(expected)
        mismatched = sorted({ver for ver in found if ver != expected_norm})
        if mismatched:
            raise RuntimeError(
                'Mach-O minimum macOS version mismatch in ' + arch + ' slice: expected '
                + expected_norm + ', found ' + ', '.join(mismatched)
            )


def probe_c_toolchain(env):
    """Captures Xcode version+build, clang version line, and macOS SDK version for C-bearing libraries."""
    xcode_lines = [
        line.strip()
        for line in subprocess.check_output(['xcodebuild', '-version'], env=env, text=True).splitlines()
        if line.strip()
    ]
    if not xcode_lines:
        raise RuntimeError('xcodebuild -version returned empty output')
    clang_lines = [
        line.strip()
        for line in subprocess.check_output(['/usr/bin/clang', '--version'], env=env, text=True).splitlines()
        if line.strip()
    ]
    if not clang_lines:
        raise RuntimeError('/usr/bin/clang --version returned empty output')
    sdk_version = subprocess.check_output(['xcrun', '--sdk', 'macosx', '--show-sdk-version'], env=env, text=True).strip()
    if not sdk_version:
        raise RuntimeError('xcrun --sdk macosx --show-sdk-version returned empty output')
    return {
        'xcode': ' / '.join(xcode_lines),
        'clang': clang_lines[0],
        'sdk': sdk_version,
    }


def verify_provenance_matches(provenance_path, spec, channel, host, deployment_targets, current_c_toolchain):
    """Fails before rebuilding if recorded provenance does not match the current build environment."""
    recorded = json.loads(Path(provenance_path).read_text())
    mismatches = []
    if recorded.get('library') != spec.name:
        mismatches.append(f"library: expected {recorded.get('library')!r}, got {spec.name!r}")
    if recorded.get('toolchain') != channel:
        mismatches.append(f"toolchain: expected {recorded.get('toolchain')!r}, got {channel!r}")
    if recorded.get('host') != host:
        mismatches.append(f"host: expected {recorded.get('host')!r}, got {host!r}")
    if recorded.get('deploymentTargets') != deployment_targets:
        mismatches.append(
            f"deploymentTargets: expected {recorded.get('deploymentTargets')!r}, got {deployment_targets!r}"
        )
    if spec.has_c_objects:
        expected_c = recorded.get('cToolchain')
        if expected_c is None:
            mismatches.append('cToolchain: missing from recorded provenance')
        else:
            for key in ('xcode', 'clang', 'sdk'):
                if expected_c.get(key) != (current_c_toolchain or {}).get(key):
                    mismatches.append(
                        f"cToolchain.{key}: expected {expected_c.get(key)!r}, got {(current_c_toolchain or {}).get(key)!r}"
                    )
    elif 'cToolchain' in recorded:
        mismatches.append('cToolchain: pure-Rust provenance must not record cToolchain')
    if mismatches:
        raise RuntimeError('Build environment does not match recorded provenance: ' + '; '.join(mismatches))


FORBIDDEN_PURE_RUST_CRATES = {
    'aws-lc-sys',
    'aws-lc-fips-sys',
    'zstd-sys',
    'ring',
    'openssl-sys',
    'cc',
    'cmake',
    'pkg-config',
    'bindgen',
    'nasm-rs',
}


def resolved_normal_and_build_packages(metadata_documents, root_crate):
    """Walks Cargo's resolved dependency graph (normal + build edges) for `root_crate`."""
    found = []
    for doc in metadata_documents or ():
        resolve = doc.get('resolve') or {}
        nodes = {node['id']: node for node in resolve.get('nodes', ())}
        by_id = {pkg['id']: pkg for pkg in doc.get('packages', ())}
        roots = [pkg['id'] for pkg in doc.get('packages', ()) if pkg.get('name') == root_crate]
        seen = set()
        stack = list(roots)
        while stack:
            current = stack.pop()
            if current in seen or current not in nodes:
                continue
            seen.add(current)
            if current in by_id:
                found.append(by_id[current])
            for dep in nodes[current].get('deps', ()):
                kinds = [dk.get('kind') for dk in dep.get('dep_kinds', ())]
                if not kinds or None in kinds or 'build' in kinds:
                    stack.append(dep['pkg'])
    return found


def verify_pure_rust_packages(spec, packages, metadata_documents=None):
    """Machine-checks that libraries declaring `has_c_objects=False` link zero C-building
    or native-`links` crates across both normal and resolved build dependencies."""
    if spec.has_c_objects:
        return
    all_pkgs = list(packages) + resolved_normal_and_build_packages(metadata_documents, spec.crate)
    offenders = sorted({
        pkg['name']
        for pkg in all_pkgs
        if pkg['name'] in FORBIDDEN_PURE_RUST_CRATES or pkg.get('links') is not None
    })
    if offenders:
        raise RuntimeError(
            spec.name + ' is declared pure-Rust (has_c_objects=False) but links C crates: ' + ', '.join(offenders)
        )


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
        raise RuntimeError(
            '`cargo tree` lists ' + name + ' ' + version + (' from ' + source if source else '')
            + ', which `cargo metadata` does not name exactly once'
        )
    return candidates[0]


def linked_packages(metadata_by_target, trees_by_target, root_crate='lpm-env-ffi'):
    """The packages linked into `root_crate` for any of the targets: those each target's
    `cargo tree` lists for building `root_crate` alone, other than workspace members."""
    linked = {}
    for metadata, tree in zip(metadata_by_target, trees_by_target, strict=True):
        packages_by_release = {}
        for package in metadata['packages']:
            packages_by_release.setdefault((package['name'], package['version']), []).append(package)
        workspace = set(metadata['workspace_members'])
        texts = tree.splitlines()
        if not texts:
            raise RuntimeError('`cargo tree` listed nothing for ' + root_crate)
        for index, text in enumerate(texts):
            line = CARGO_TREE_LINE.fullmatch(text.removesuffix(CARGO_TREE_REPEAT))
            if line is None:
                raise RuntimeError('Unexpected `cargo tree` line: ' + text)
            package = built_package(packages_by_release, line)
            if index == 0 and (package['name'] != root_crate or package['id'] not in workspace):
                raise RuntimeError('`cargo tree` starts at ' + text + ' instead of ' + root_crate)
            if package['id'] not in workspace:
                linked[package['id']] = package
    return sorted(linked.values(), key=lambda package: (package['name'], package['version'], package['id']))


def normalized(data):
    text = data.decode('utf-8', errors='replace').replace('\r\n', '\n').replace('\r', '\n')
    return '\n'.join(line.rstrip() for line in text.split('\n')).strip('\n')


def is_apache_license(text):
    return re.match(r'\s*Apache License\s+Version 2\.0', text) is not None


def extra_license_texts(crate_dir):
    """Reviewed license texts shipped under `<crate_dir>/third-party-licenses/<name>-<version>.txt`
    for crates whose crates.io archive omits a LICENSE file."""
    directory = crate_dir / 'third-party-licenses'
    if not directory.is_dir():
        return {}
    return {
        path.stem: normalized(path.read_bytes())
        for path in sorted(directory.glob('*.txt'))
        if path.is_file()
    }


def license_texts(package, mit_text, reviewed_extras=None):
    """The license, copyright and notice files a package ships. A package that may
    be used under MIT alone leaves out its Apache License text when it ships an MIT
    one. One that ships none and offers MIT gets the MIT text in its authors' name;
    one with a reviewed per-version text under `third-party-licenses/` uses that;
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
    if reviewed_extras:
        key = package['name'] + '-' + package['version']
        if key in reviewed_extras:
            return [reviewed_extras[key]]
    if 'MIT' in terms:
        holders = ', '.join(package.get('authors') or []) or 'the ' + package['name'] + ' authors'
        return [normalized(mit_text.replace('<year> <copyright holders>', holders).encode())]
    raise RuntimeError(package['name'] + ' ' + package['version'] + ' ships no license text; review its license and add its notice')


def third_party_notices(packages, mit_text, data_notices, std_notice, title='Third-party notices for the LPM env engine', reviewed_extras=None):
    """One HTML document of the notices for everything the library links."""
    body = re.search(r'<body>(.*)</body>', std_notice, re.DOTALL | re.IGNORECASE)
    if body is None:
        raise RuntimeError('The Rust standard library notices have no body')
    numbers = {}
    items = []
    for package in packages:
        texts = [numbers.setdefault(text, len(numbers) + 1) for text in license_texts(package, mit_text, reviewed_extras=reviewed_extras)]
        name, version = html.escape(package['name']), html.escape(package['version'])
        if package['source'] in {None, CRATES_IO}:
            origin = 'https://crates.io/crates/' + name + '/' + version + (' with changes by LPM' if package['source'] is None else '')
        else:
            origin = html.escape(package['source'])
        items.append(
            '<li><b>' + name + '</b> ' + version + ', ' + html.escape(package.get('license') or 'see its texts')
            + ', source ' + origin
            + ', texts ' + ', '.join('<a href="#text-' + str(number) + '">' + str(number) + '</a>' for number in texts) + '</li>')
    escaped_title = html.escape(title)
    parts = [
        '<!DOCTYPE html>\n<html>\n<head>\n<meta charset="UTF-8">\n<title>' + escaped_title + '</title>\n</head>\n<body>',
        '<h1>' + escaped_title + '</h1>',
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
    """Make frozen hold exactly the files root has at paths."""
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


def export(root, target_dir, output, library='LPMEnv', verify_provenance=None, allow_c_toolchain_change=False):
    spec = library_spec(library)
    target_dir = target_dir.resolve() / 'env-engine-export'
    target_dir.mkdir(parents=True, exist_ok=True)
    with (target_dir / 'export.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return export_locked(
            root,
            target_dir,
            output,
            spec,
            verify_provenance=verify_provenance,
            allow_c_toolchain_change=allow_c_toolchain_change,
        )


def export_locked(root, target_dir, output, spec=None, verify_provenance=None, allow_c_toolchain_change=False):
    spec = library_spec(spec or 'LPMEnv')
    target_dir = target_dir.resolve()
    output = output.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    allowed_names = {spec.xcframework_name, 'provenance.json', NOTICES}
    if spec.include_fixtures:
        allowed_names.add(BUNDLED_FIXTURES.parts[0])
    if output.exists() and any(path.name not in allowed_names for path in output.iterdir()):
        raise RuntimeError('Output contains files outside the engine bundle')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    recorded_sources = source_hashes(root, spec)
    for relative, digest in recorded_sources.items():
        try:
            committed = subprocess.check_output(['git', 'show', revision + ':' + relative], cwd=root, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as error:
            raise RuntimeError('Engine inputs do not match the recorded revision: ' + relative) from error
        if hashlib.sha256(committed).hexdigest() != digest:
            raise RuntimeError('Engine inputs do not match the recorded revision: ' + relative)
    paths = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], cwd=root).split(b'\0')
    targets = list(TARGETS)
    with tempfile.TemporaryDirectory(prefix='.lpm-env-export-', dir=output.parent) as publication:
        frozen = target_dir / 'source'
        capture(root, paths, frozen)
        sources = source_hashes(frozen, spec)
        if source_hashes(root, spec) != sources:
            raise RuntimeError('Engine sources changed during capture')
        abi_version = header_abi_version(frozen, spec)
        channel = pinned_toolchain(frozen)
        full_toolchain = full_toolchain_name(channel)
        # Never pass SDKROOT through from os.environ: let xcrun/clang select the pinned SDK cleanly.
        env = {key: value for key, value in os.environ.items() if key in {
            'PATH', 'HOME', 'TMPDIR', 'CARGO_HOME', 'RUSTUP_HOME', 'DEVELOPER_DIR',
        }}
        sysroot, host, commit = toolchain_identity(full_toolchain, env)
        # Invoke the pinned toolchain's own cargo/rustc directly when present so
        # PATH shims (e.g. build cache wrappers) cannot inject non-deterministic
        # artifacts into reproducible xcframework exports.
        sysroot_cargo = sysroot / 'bin/cargo'
        sysroot_rustc = sysroot / 'bin/rustc'
        if sysroot_cargo.is_file() and sysroot_rustc.is_file():
            cargo_cmd = [str(sysroot_cargo)]
            env['RUSTC'] = str(sysroot_rustc)
        else:
            cargo_cmd = ['cargo', '+' + full_toolchain]

        c_toolchain = probe_c_toolchain(env) if spec.has_c_objects else None

        cargo_home = Path(env.get('CARGO_HOME', str(Path.home() / '.cargo')))
        if not cargo_home.is_absolute():
            cargo_home = frozen / cargo_home
        homes = dict.fromkeys([str(cargo_home.resolve()), str(cargo_home)])
        library_sources = sysroot / 'lib/rustlib/src/rust'
        flags = ['--remap-path-prefix=' + str(frozen) + '=/lpm-rust-client'] + [
            '--remap-path-prefix=' + home + '=/lpm-cargo' for home in homes
        ]
        flags += [
            '--remap-path-prefix=' + path + '=/rustc/' + commit
            for path in dict.fromkeys([str(library_sources.resolve()), str(library_sources)])
        ]
        env.update(
            CARGO_TARGET_DIR=str(target_dir),
            CARGO_INCREMENTAL='0',
            RUSTC_WRAPPER='',
            RUSTC_WORKSPACE_WRAPPER='',
            ZERO_AR_DATE='1',
            CC='/usr/bin/clang',
            CXX='/usr/bin/clang++',
            AR='/usr/bin/ar',
            AWS_LC_SYS_USE_SYSTEM='0',
            AWS_LC_SYS_CMAKE_BUILDER='0',
            CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags),
        )
        deployment_targets = {
            target: query_deployment_target(full_toolchain, target, env)
            for target in targets
        }
        if verify_provenance is not None:
            verify_provenance_matches(
                verify_provenance, spec, channel, host, deployment_targets, c_toolchain
            )
        elif spec.has_c_objects and not allow_c_toolchain_change:
            existing_provenance = output / 'provenance.json'
            if existing_provenance.is_file():
                verify_provenance_matches(
                    existing_provenance, spec, channel, host, deployment_targets, c_toolchain
                )
        target_envs = {
            target: {**env, 'MACOSX_DEPLOYMENT_TARGET': deployment_targets[target]}
            for target in targets
        }
        for target in targets:
            if shutil.disk_usage(target_dir).free < 10 * 1024**3:
                raise RuntimeError('At least 10 GiB free is required on the Cargo target volume')
            subprocess.run(
                [*cargo_cmd, 'build', '--locked', '--release', '-p', spec.crate, '--target', target],
                cwd=frozen,
                env=target_envs[target],
                check=True,
            )
        staging = Path(publication) / 'bundle'
        staging.mkdir()
        library = Path(publication) / spec.archive_name
        artifact = staging / spec.xcframework_name
        subprocess.run(
            [
                'lipo', '-create',
                *[str(target_dir / target / 'release' / spec.staticlib_filename) for target in targets],
                '-output', str(library),
            ],
            env=env,
            check=True,
        )
        objcopy = sysroot / 'lib/rustlib' / host / 'bin/llvm-objcopy'
        subprocess.run(
            [
                str(objcopy),
                '--strip-debug',
                '--enable-deterministic-archives',
                '--remove-section=__LLVM,__bitcode',
                '--remove-section=__LLVM,__cmdline',
                str(library),
            ],
            env=env,
            check=True,
        )
        verify_archive_min_os(library, deployment_targets, env)
        home = Path.home()
        local = [
            str(target_dir),
            *homes,
            *dict.fromkeys([str(sysroot.resolve()), str(sysroot)]),
            *(dict.fromkeys([str(home.resolve()), str(home)]) if len(home.resolve().parts) > 1 else []),
        ]
        if leaked := local_paths_in(library, list(dict.fromkeys(local))):
            raise RuntimeError(
                'The engine library names a local path, so another computer could never rebuild it: '
                + ', '.join(leaked)
            )
        headers_dir = frozen / spec.crate_dir / 'include'
        if spec.name != 'LPMEnv':
            # Namespace static-library headers under <LibraryName>/ so
            # ProcessXCFramework never collides on include/module.modulemap when
            # one Xcode project or SwiftPM package builds multiple xcframeworks.
            namespaced_headers = Path(publication) / 'headers'
            shutil.copytree(headers_dir, namespaced_headers / spec.name)
            headers_dir = namespaced_headers
        subprocess.run(
            [
                'xcodebuild', '-create-xcframework',
                '-library', str(library),
                '-headers', str(headers_dir),
                '-output', str(artifact),
            ],
            env=env,
            check=True,
        )
        files = {str(path.relative_to(staging)): file_hash(path) for path in artifact.rglob('*') if path.is_file()}
        metadata = [
            json.loads(
                subprocess.check_output(
                    [*cargo_cmd, 'metadata', '--locked', '--format-version', '1', '--filter-platform', target],
                    cwd=frozen,
                    env=target_envs[target],
                )
            )
            for target in targets
        ]
        trees = [
            subprocess.check_output(
                [
                    *cargo_cmd, 'tree', '--locked', '--offline',
                    '-p', spec.crate, '--target', target,
                    '--edges', 'normal,no-proc-macro', '--prefix', 'none', '--format', '{p}', '--color', 'never',
                ],
                cwd=frozen,
                env=target_envs[target],
                text=True,
            )
            for target in targets
        ]
        licenses = sysroot / 'share/doc/rust'
        linked = linked_packages(metadata, trees, root_crate=spec.crate)
        verify_pure_rust_packages(spec, linked, metadata_documents=metadata)
        notices = third_party_notices(
            linked,
            (licenses / 'licenses/MIT.txt').read_text(),
            [path.read_bytes() for path in sorted((frozen / spec.crate_dir / 'include').glob('*NOTICE*'))],
            (licenses / 'COPYRIGHT-library.html').read_text(),
            title=spec.notice_title,
            reviewed_extras=extra_license_texts(frozen / spec.crate_dir),
        )
        (staging / NOTICES).write_text(notices)
        fixtures = {}
        if spec.include_fixtures:
            for fixture in fixture_paths(frozen):
                bundled = staging / BUNDLED_FIXTURES / fixture.name
                bundled.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(fixture, bundled)
                fixtures[str(BUNDLED_FIXTURES / fixture.name)] = file_hash(bundled)
        provenance = dict(
            abiVersion=abi_version,
            library=spec.name,
            toolchain=channel,
            host=host,
            targets=targets,
            deploymentTargets=deployment_targets,
            repository='https://github.com/lpm-dev/rust-client',
            revision=revision,
            sources=sources,
            artifacts=files,
            notices=file_hash(staging / NOTICES),
        )
        if spec.include_fixtures:
            provenance['fixtures'] = fixtures
        if c_toolchain is not None:
            provenance['cToolchain'] = c_toolchain
        (staging / 'provenance.json').write_text(json.dumps(provenance, indent=2, sort_keys=True) + '\n')
        if source_hashes(root, spec) != sources or subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() != revision:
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
    print('Exported ' + str(output / spec.xcframework_name))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', choices=sorted(LIBRARIES), default='LPMEnv')
    parser.add_argument('--target-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify-provenance', type=Path, default=None)
    parser.add_argument('--allow-c-toolchain-change', action='store_true')
    args = parser.parse_args()
    export(
        Path(__file__).resolve().parents[1],
        args.target_dir,
        args.output,
        library=args.library,
        verify_provenance=args.verify_provenance,
        allow_c_toolchain_change=args.allow_c_toolchain_change,
    )


if __name__ == '__main__':
    main()
