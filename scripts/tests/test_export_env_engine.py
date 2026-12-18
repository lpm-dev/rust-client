import collections
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('exporter', Path(__file__).resolve().parents[1] / 'export-env-engine.py')
exporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)

GIB = 1024**3
DiskUsage = collections.namedtuple('DiskUsage', 'total used free')


def setUpModule():
    # The stubbed builds write almost nothing, so the exporter's 10 GiB free-space check would only make these
    # tests depend on the host's disk.
    free_space = patch.object(exporter.shutil, 'disk_usage', return_value=DiskUsage(1024 * GIB, 0, 1024 * GIB))
    free_space.start()
    unittest.addModuleCleanup(free_space.stop)


HEADER = '#ifndef LPM_ENV_H\n#define LPM_ENV_H\n#define LPM_ENV_ABI_VERSION 7\n#endif\n'
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
MIT_TEXT = 'MIT License\n\nCopyright (c) <year> <copyright holders>\n\nPermission is hereby granted, free of charge.\n'
STD_NOTICE = '<!DOCTYPE html>\n<html><head><title>std</title></head>\n<body>\n<h1>Copyright notices for The Rust Standard Library</h1>\n</body></html>\n'
APACHE = 'Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/\n'


def package(name, version='1.0.0', source=REGISTRY, license='MIT', directory=None, proc_macro=False, authors=(), license_file=None):
    return {
        'id': name + ' ' + version, 'name': name, 'version': version, 'source': source, 'license': license,
        'authors': list(authors), 'license_file': license_file,
        'manifest_path': str((directory or Path('/registry') / (name + '-' + version)) / 'Cargo.toml'),
        'targets': [{'kind': ['proc-macro' if proc_macro else 'lib']}],
    }


def metadata(packages, edges, workspace=None):
    """`cargo metadata` output for packages, with edges from a package's id to (dependency id, kind). The
    workspace members are the given ids, or else every package without a source."""
    members = workspace if workspace is not None else [entry['id'] for entry in packages if entry['source'] is None]
    return {'packages': packages, 'workspace_members': members, 'resolve': {'nodes': [
        {'id': entry['id'], 'deps': [{'pkg': dependency, 'dep_kinds': [{'kind': kind, 'target': None}]} for dependency, kind in edges.get(entry['id'], [])]}
        for entry in packages]}}


def fake_sysroot(directory):
    """A toolchain sysroot with the license files the notices read."""
    licenses = directory / 'share/doc/rust'
    (licenses / 'licenses').mkdir(parents=True, exist_ok=True)
    (licenses / 'licenses/MIT.txt').write_text(MIT_TEXT)
    (licenses / 'COPYRIGHT-library.html').write_text(STD_NOTICE)
    return directory


ENGINE_METADATA = json.dumps(metadata([package('lpm-env-ffi', source=None)], {}))


def tree(*packages):
    """`cargo tree --prefix none --format {p}` output listing packages as Cargo prints them: a proc macro
    marked, and a package without a source naming its directory."""
    return ''.join(entry['name'] + ' v' + entry['version']
                   + (' (proc-macro)' if any('proc-macro' in target['kind'] for target in entry['targets']) else '')
                   + ('' if entry['source'] else ' (' + str(Path(entry['manifest_path']).parent) + ')') + '\n'
                   for entry in packages)


def repeated(*packages):
    """The lines `cargo tree` prints for packages it has already listed."""
    return tree(*packages).replace('\n', ' (*)\n')


ENGINE_TREE = tree(package('lpm-env-ffi', source=None))


def engine_cargo(args, **kwargs):
    """What a stubbed `cargo` call the export reads prints."""
    return ENGINE_TREE if 'tree' in args else ENGINE_METADATA
RUSTC_COMMIT = 'c' * 40
RUSTC_VERSION = 'rustc 1.23.4 (cccccccc 2026-01-01)\nhost: aarch64-apple-darwin\ncommit-hash: ' + RUSTC_COMMIT + '\n'
PINNED_TOOLCHAIN = '1.23.4'
FULL_PINNED_TOOLCHAIN = PINNED_TOOLCHAIN + '-aarch64-apple-darwin'
DEPLOYMENT_TARGETS = {
    'aarch64-apple-darwin': '11.0',
    'x86_64-apple-darwin': '10.12',
}


def stub_otool_output(args):
    arch = args[args.index('-arch') + 1]
    ver = '11.0' if arch == 'arm64' else '10.12'
    return (
        'Archive : lib.a\n'
        'lib.a(obj.o):\n'
        'Load command 0\n'
        '      cmd LC_BUILD_VERSION\n'
        '  cmdsize 32\n'
        ' platform 1\n'
        '    minos ' + ver + '\n'
        '      sdk 15.2\n'
    )


def stub_rustc_output(args, sysroot):
    if '--print' in args:
        kind = args[args.index('--print') + 1]
        if kind == 'sysroot':
            return str(sysroot) + '\n'
        if kind == 'deployment-target':
            target = args[args.index('--target') + 1]
            return 'deployment_target=' + DEPLOYMENT_TARGETS[target] + '\n'
    return RUSTC_VERSION
MANIFESTS = {
    'rust-toolchain.toml': '[toolchain]\nchannel = "' + PINNED_TOOLCHAIN + '"\ncomponents = ["clippy", "rustfmt"]\n',
    'Cargo.toml': '[workspace.dependencies]\nlpm-env = { path = "crates/lpm-env" }\nlpm-env-source = { path = "crates/lpm-env-source" }\n',
    'crates/lpm-env/Cargo.toml': '[dependencies]\n',
    'crates/lpm-env-source/Cargo.toml': '[dependencies]\nlpm-env.workspace = true\n',
    'crates/lpm-env-ffi/Cargo.toml': '[dependencies]\nlpm-env-source.workspace = true\n',
}


def library_sources_remaps(sysroot):
    library_sources = sysroot / 'lib/rustlib/src/rust'
    return ['--remap-path-prefix=' + path + '=/rustc/' + RUSTC_COMMIT for path in dict.fromkeys([str(library_sources.resolve()), str(library_sources)])]


def write_sources(root, marker='original'):
    """An engine source tree: manifests the exporter walks, sources holding marker, and the header."""
    for name, text in MANIFESTS.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for name in ['Cargo.lock', 'scripts/export-env-engine.py', 'crates/lpm-env/src/lib.rs', 'crates/lpm-env-source/src/lib.rs']:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(marker)
    header = root / 'crates/lpm-env-ffi/include/lpm_env.h'
    header.parent.mkdir(parents=True, exist_ok=True)
    header.write_text(HEADER if marker == 'original' else HEADER + marker)
    fixture = root / exporter.FIXTURES / 'markers.json'
    fixture.parent.mkdir(parents=True, exist_ok=True)
    fixture.write_text('{"marker": "' + marker + '"}\n')


class EngineExportTests(unittest.TestCase):
    def test_provenance_abi_version_comes_from_the_header(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            header = root / 'crates/lpm-env-ffi/include/lpm_env.h'
            header.parent.mkdir(parents=True)
            header.write_text(HEADER)
            self.assertEqual(exporter.header_abi_version(root), 7)
            for text in ['#define LPM_ENV_ABI_VERSION\n', '#define LPM_ENV_ABI_VERSION two\n', '#define LPM_ENV_INPUT_LIMIT 2\n']:
                header.write_text(text)
                with self.assertRaisesRegex(RuntimeError, 'LPM_ENV_ABI_VERSION'):
                    exporter.header_abi_version(root)

    def test_provenance_covers_every_workspace_crate_the_engine_builds_from(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_sources(root)
            manifests = {
                'Cargo.toml': MANIFESTS['Cargo.toml'] + 'common = { path = "crates/lpm-common", package = "lpm-common" }\nunused = { path = "crates/unused" }\nserde = "1"\n',
                'crates/lpm-env-ffi/Cargo.toml': '[dependencies]\nlpm-env-source.workspace = true\nserde.workspace = true\n[target.\'cfg(unix)\'.dependencies]\ncommon = { workspace = true, features = ["extra"] }\n',
                'crates/lpm-common/Cargo.toml': '[build-dependencies]\nhelper = { path = "../lpm-build-helper" }\n',
                'crates/lpm-build-helper/Cargo.toml': '[dependencies]\n',
                'crates/unused/Cargo.toml': '[dependencies]\n',
            }
            for name, text in manifests.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            (root / 'crates/lpm-build-helper/src').mkdir()
            (root / 'crates/lpm-build-helper/src/lib.rs').write_text('helper')

            self.assertEqual(exporter.engine_crates(root), [Path('crates') / name for name in ['lpm-build-helper', 'lpm-common', 'lpm-env', 'lpm-env-ffi', 'lpm-env-source']])
            self.assertIn('crates/lpm-build-helper/src/lib.rs', exporter.source_hashes(root))
            self.assertNotIn('crates/unused/Cargo.toml', exporter.source_hashes(root))

            (root / 'crates/lpm-build-helper/Cargo.toml').write_text('[dependencies]\noutside = { path = "../../../elsewhere" }\n')
            with self.assertRaisesRegex(RuntimeError, 'outside the repository: outside'):
                exporter.engine_crates(root)

    def test_provenance_covers_each_patched_directory_the_engine_reaches_and_no_other(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_sources(root)
            manifests = {
                'Cargo.toml': MANIFESTS['Cargo.toml'] + '\n[patch.crates-io]\nzxcvbn = { path = "vendor/zxcvbn" }\nring = { path = "vendor/ring" }\noxc_parser = { path = "vendor/oxc_parser" }\n',
                'crates/lpm-env-ffi/Cargo.toml': '[dependencies]\nlpm-env-source.workspace = true\nstrength = { version = "3", package = "zxcvbn" }\naes = "1"\n[dev-dependencies]\noxc_parser = "0.157"\n',
                'vendor/zxcvbn/Cargo.toml': '[dependencies.fancy-regex]\nversion = "0.11"\n',
                'vendor/ring/Cargo.toml': '[dependencies]\n',
                'vendor/oxc_parser/Cargo.toml': '[dependencies]\n',
                'Cargo.lock': (
                    'version = 4\n'
                    '[[package]]\nname = "lpm-env-ffi"\nversion = "0.1.0"\ndependencies = ["aes", "lpm-env-source", "oxc_parser", "zxcvbn"]\n'
                    '[[package]]\nname = "aes"\nversion = "1.0.0"\nsource = "' + REGISTRY + '"\ndependencies = ["cipher 1.0.0"]\n'
                    '[[package]]\nname = "cipher"\nversion = "1.0.0"\nsource = "' + REGISTRY + '"\ndependencies = ["ring"]\n'
                    '[[package]]\nname = "ring"\nversion = "0.17.0"\n'
                    '[[package]]\nname = "zxcvbn"\nversion = "3.1.1"\ndependencies = ["fancy-regex"]\n'
                    '[[package]]\nname = "fancy-regex"\nversion = "0.11.0"\nsource = "' + REGISTRY + '"\n'
                    '[[package]]\nname = "oxc_parser"\nversion = "0.157.0"\n'
                ),
            }
            for name, text in manifests.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            for name in ['vendor/zxcvbn/src/scoring.rs', 'vendor/oxc_parser/src/lib.rs']:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text('source')

            self.assertEqual(exporter.engine_crates(root), [Path('crates') / name for name in ['lpm-env', 'lpm-env-ffi', 'lpm-env-source']] + [Path('vendor/ring'), Path('vendor/zxcvbn')])
            self.assertIn('vendor/zxcvbn/src/scoring.rs', exporter.source_hashes(root))
            self.assertNotIn('vendor/oxc_parser/src/lib.rs', exporter.source_hashes(root), 'a dev-dependency is not linked')

            (root / 'Cargo.toml').write_text(manifests['Cargo.toml'].replace('vendor/ring', '../ring'))
            with self.assertRaisesRegex(RuntimeError, 'outside the repository: ring'):
                exporter.engine_crates(root)

    def test_archive_hashing_streams_without_reading_the_complete_file(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'library'
            data = b'0123456789abcdef' * 262144
            path.write_bytes(data)
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('whole file read')):
                self.assertEqual(exporter.file_hash(path), hashlib.sha256(data).hexdigest())

    def test_revision_admission_rejects_dirty_engine_inputs_and_allows_unrelated_edits(self):
        for state in ('modified', 'staged', 'untracked', 'unrelated'):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / 'source'
                write_sources(root)
                subprocess.run(['git', 'init', '-q', str(root)], check=True)
                subprocess.run(['git', '-C', str(root), 'add', '.'], check=True)
                subprocess.run(['git', '-C', str(root), '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture'], check=True)
                changed = root / ('notes.txt' if state == 'unrelated' else 'crates/lpm-env/src/new.rs' if state == 'untracked' else 'crates/lpm-env/src/lib.rs')
                changed.write_text('changed')
                if state == 'staged': subprocess.run(['git', '-C', str(root), 'add', '.'], check=True)
                real_run = subprocess.run
                def reject_build(args, **kwargs):
                    if args[0] == 'git': return real_run(args, **kwargs)
                    if state == 'unrelated': raise RuntimeError('fixture build reached')
                    raise AssertionError('dirty export attempted a build')
                with patch.object(exporter.subprocess, 'run', side_effect=reject_build):
                    with self.assertRaisesRegex(RuntimeError, 'fixture build reached' if state == 'unrelated' else 'recorded revision'):
                        exporter.export(root, Path(temporary) / 'target', Path(temporary) / 'output')

    def scenario(self, failure):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            (output / 'LPMEnv.xcframework').mkdir(parents=True)
            (output / 'LPMEnv.xcframework/old').write_bytes(b'old bundle')
            (output / 'provenance.json').write_bytes(b'old provenance')
            paths = b'\0'.join(str(path.relative_to(root)).encode() for path in root.rglob('*') if path.is_file()) + b'\0'
            builds = []

            def command(args, **kwargs):
                if args[0] == 'cargo':
                    if failure == 'canonical':
                        self.assertEqual(kwargs['cwd'], kwargs['cwd'].resolve())
                        self.assertTrue(kwargs['cwd'].is_relative_to((Path(temporary) / 'target-real').resolve()))
                    if failure == 'remap-spaces':
                        # macOS's temporary directory is reached through the /var symlink; Linux's isn't.
                        homes = dict.fromkeys([str(cargo_home.resolve()), str(cargo_home)])
                        self.assertEqual(kwargs['env']['CARGO_ENCODED_RUSTFLAGS'].split('\x1f'), [
                            '--remap-path-prefix=' + str(kwargs['cwd']) + '=/lpm-rust-client',
                            *['--remap-path-prefix=' + home + '=/lpm-cargo' for home in homes],
                            *library_sources_remaps(sysroot),
                        ])
                    if failure == 'cargo-home-alias':
                        self.assertEqual(kwargs['env']['CARGO_HOME'], str(cargo_home))
                        self.assertEqual(kwargs['env']['CARGO_ENCODED_RUSTFLAGS'].split('\x1f'), [
                            '--remap-path-prefix=' + str(kwargs['cwd']) + '=/lpm-rust-client',
                            '--remap-path-prefix=' + str(cargo_home.resolve()) + '=/lpm-cargo',
                            '--remap-path-prefix=' + str(cargo_home) + '=/lpm-cargo',
                            *library_sources_remaps(sysroot),
                        ])
                    builds.append(kwargs['cwd'])
                    self.assertNotEqual(kwargs['cwd'], root)
                    self.assertEqual((kwargs['cwd'] / 'crates/lpm-env/src/lib.rs').read_text(), 'original')
                    if failure == 'mutation' and len(builds) == 1:
                        (root / 'crates/lpm-env/src/lib.rs').write_text('changed')
                if args[0] == 'lipo':
                    if failure in {'packaging', 'canonical', 'remap-spaces', 'cargo-home-alias'}:
                        raise subprocess.CalledProcessError(1, args)
                    leaked = {'local-sysroot': sysroot / 'lib/rustlib/src/rust/library/core/src/lib.rs',
                              'local-cargo-home': cargo_home / 'registry/src/serde/de.rs',
                              'local-target': target.resolve() / 'env-engine-export/aarch64-apple-darwin/release/build/out.rs',
                              'local-home': Path.home() / 'notes.txt'}.get(failure)
                    Path(args[-1]).write_bytes(b'library\0' + (str(leaked).encode() + b'\0' if leaked else b''))
                if failure == 'environment' and args[0] in {'lipo', 'xcrun', 'xcodebuild'}:
                    self.assertEqual(kwargs['env']['ZERO_AR_DATE'], '1')
                if failure == 'pinned-strip' and (args[0] == 'xcrun' or args[0].endswith('llvm-objcopy')):
                    self.assertEqual(args[0], str(sysroot / 'lib/rustlib/aarch64-apple-darwin/bin/llvm-objcopy'))
                    self.assertIn('--remove-section=__LLVM,__bitcode', args)
                    self.assertIn('--remove-section=__LLVM,__cmdline', args)
                    self.assertIn('--enable-deterministic-archives', args)
                if args[0] == 'xcodebuild':
                    if failure in {'environment','pinned-strip'}:
                        raise subprocess.CalledProcessError(1, args)
                    artifact = Path(args[-1])
                    artifact.mkdir()
                    (artifact / 'library').write_bytes(b'new bundle')

            sysroot = fake_sysroot(Path(temporary) / ('pinned/rust-' + PINNED_TOOLCHAIN))

            def read(args, **kwargs):
                if args[:2] == ['git', 'show']: return (root / args[2].split(':', 1)[1]).read_bytes()
                if args[0] == 'rustc':
                    return stub_rustc_output(args, sysroot)
                if args[0] == 'otool':
                    return stub_otool_output(args)
                if args[0] == 'cargo': return engine_cargo(args)
                return paths if args[1] == 'ls-files' else 'a' * 40 + '\n'

            target = Path(temporary) / 'target'
            if failure == 'canonical':
                (Path(temporary) / 'target-real').mkdir()
                target.symlink_to(Path(temporary) / 'target-real', target_is_directory=True)
            cargo_home = Path(temporary) / 'cargo home with spaces'
            if failure == 'cargo-home-alias':
                (Path(temporary) / 'cargo-real').mkdir()
                cargo_home = Path(temporary) / 'cargo-alias'
                cargo_home.symlink_to(Path(temporary) / 'cargo-real', target_is_directory=True)

            with patch.dict(exporter.os.environ, {'CARGO_HOME': str(cargo_home)}), patch.object(exporter.subprocess, 'run', side_effect=command), patch.object(exporter.subprocess, 'check_output', side_effect=read):
                with self.assertRaises((RuntimeError, subprocess.CalledProcessError)) as raised:
                    exporter.export(root, target, output)
            # An earlier step's failure, such as too little free disk, would otherwise pass the scenario without running it.
            if failure == 'mutation':
                self.assertEqual(str(raised.exception), 'Engine sources changed during export')
            elif failure.startswith('local-'):
                self.assertIsInstance(raised.exception, RuntimeError)
                self.assertTrue(str(raised.exception).startswith('The engine library names a local path, so another computer could never rebuild it: '),
                                raised.exception)
            else:
                self.assertIsInstance(raised.exception, subprocess.CalledProcessError)
                self.assertEqual(raised.exception.cmd[0], 'xcodebuild' if failure in {'environment', 'pinned-strip'} else 'lipo')
            self.assertEqual((output / 'LPMEnv.xcframework/old').read_bytes(), b'old bundle')
            self.assertEqual((output / 'provenance.json').read_bytes(), b'old provenance')

    def test_notices_read_the_dependency_graph_with_a_cargo_cache_holding_only_what_the_engine_build_fetched(self):
        """A clean runner's cache holds what building lpm-env-ffi fetched, while `cargo metadata`
        resolves every workspace package, which it can't fetch offline. `cargo tree` reads only what the
        build fetched."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            paths = b'\0'.join(str(path.relative_to(root)).encode() for path in root.rglob('*') if path.is_file()) + b'\0'
            sysroot = fake_sysroot(Path(temporary) / 'sysroot')
            cache = set()

            def command(args, **kwargs):
                if args[0] == 'cargo':
                    cache.add('engine dependencies')
                    library = Path(kwargs['env']['CARGO_TARGET_DIR']) / args[-1] / 'release/liblpm_env_ffi.a'
                    library.parent.mkdir(parents=True, exist_ok=True)
                    library.write_bytes(b'library')
                elif args[0] == 'lipo':
                    Path(args[-1]).write_bytes(b'library')
                elif args[0] == 'xcodebuild':
                    artifact = Path(args[-1])
                    artifact.mkdir()
                    (artifact / 'library').write_bytes(b'bundle')

            def read(args, **kwargs):
                if args[:2] == ['git', 'show']: return (root / args[2].split(':', 1)[1]).read_bytes()
                if args[0] == 'rustc':
                    return stub_rustc_output(args, sysroot)
                if args[0] == 'otool':
                    return stub_otool_output(args)
                if args[:3] == ['cargo', '+' + FULL_PINNED_TOOLCHAIN, 'metadata']:
                    if '--offline' in args and 'workspace dependencies' not in cache:
                        raise subprocess.CalledProcessError(101, args, stderr=b'attempting to make an HTTP request, but --offline was specified')
                    cache.add('workspace dependencies')
                    return engine_cargo(args)
                if args[:3] == ['cargo', '+' + FULL_PINNED_TOOLCHAIN, 'tree']:
                    self.assertIn('engine dependencies', cache)
                    return engine_cargo(args)
                return paths if args[1] == 'ls-files' else 'a' * 40 + '\n'

            with patch.object(exporter.subprocess, 'run', side_effect=command), patch.object(exporter.subprocess, 'check_output', side_effect=read):
                exporter.export(root, Path(temporary) / 'target', output)
            self.assertIn('The Rust standard library', (output / exporter.NOTICES).read_text())

    def test_notices_list_what_building_the_engine_alone_links_and_no_crate_only_the_workspace_reaches(self):
        """`cargo metadata` resolves features for the whole workspace, so its graph can reach a crate that
        another member's features pull in. The engine is built alone, and links what `cargo tree` lists
        for that build."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            ffi = package('lpm-env-ffi', source=None)
            getrandom = package('getrandom', version='0.4.3', directory=Path(temporary) / 'registry/getrandom-0.4.3')
            rand_core = package('rand_core', version='0.10.1', directory=Path(temporary) / 'registry/rand_core-0.10.1')
            for entry in (getrandom, rand_core):
                directory = Path(entry['manifest_path']).parent
                directory.mkdir(parents=True)
                (directory / 'LICENSE-MIT').write_text('Permission is hereby granted, by the ' + entry['name'] + ' authors.\n')
            graph = json.dumps(metadata([ffi, getrandom, rand_core], {ffi['id']: [(getrandom['id'], None)], getrandom['id']: [(rand_core['id'], None)]}))
            builds, trees = [], []

            def cargo(args, **kwargs):
                if 'tree' in args:
                    trees.append((args, kwargs))
                    return tree(ffi, getrandom)
                return graph

            self.exported_with(root, temporary, output, [], on_build=lambda directory, env: builds.append((directory, env)), cargo=cargo)
            notices = (output / exporter.NOTICES).read_text()
            self.assertIn('<b>getrandom</b> 0.4.3', notices)
            self.assertNotIn('rand_core', notices)
            self.assertEqual([args[args.index('--target') + 1] for args, _ in trees], ['aarch64-apple-darwin', 'x86_64-apple-darwin'])
            for (args, kwargs), (directory, env) in zip(trees, builds, strict=True):
                self.assertEqual(args[args.index('-p') + 1], 'lpm-env-ffi')
                self.assertEqual(args[args.index('--edges') + 1], 'normal,no-proc-macro')
                self.assertEqual(args[args.index('--prefix') + 1], 'none')
                self.assertEqual(args[args.index('--format') + 1], '{p}')
                self.assertEqual(args[args.index('--color') + 1], 'never')
                self.assertIn('--locked', args)
                self.assertIn('--offline', args)
                self.assertNotIn('--all-features', args)
                self.assertEqual((kwargs['cwd'], kwargs['env']), (directory, env))

    def exported_with(self, root, temporary, output, built, on_build=lambda directory, env: None, cargo=engine_cargo):
        """Export root with stubbed tools, recording the toolchain each cargo and rustc call names in built.
        on_build sees the directory and environment of each Cargo build, and cargo gives what each `cargo`
        call the export reads prints."""
        paths = b'\0'.join(str(path.relative_to(root)).encode() for path in root.rglob('*') if path.is_file()) + b'\0'
        sysroot = fake_sysroot(Path(temporary) / 'sysroot')

        def command(args, **kwargs):
            if args[0] == 'cargo':
                built.append(args[1])
                on_build(kwargs['cwd'], kwargs['env'])
                library = Path(kwargs['env']['CARGO_TARGET_DIR']) / args[-1] / 'release/liblpm_env_ffi.a'
                library.parent.mkdir(parents=True, exist_ok=True)
                library.write_bytes(b'library')
            elif args[0] == 'lipo':
                Path(args[-1]).write_bytes(b'library')
            elif args[0] == 'xcodebuild':
                artifact = Path(args[-1])
                artifact.mkdir()
                (artifact / 'library').write_bytes(b'bundle')

        def read(args, **kwargs):
            if args[:2] == ['git', 'show']: return (root / args[2].split(':', 1)[1]).read_bytes()
            if args[0] in {'cargo', 'rustc'}:
                built.append(args[1])
            if args[0] == 'rustc':
                return stub_rustc_output(args, sysroot)
            if args[0] == 'otool':
                return stub_otool_output(args)
            if args[0] == 'cargo': return cargo(args, **kwargs)
            return paths if args[1] == 'ls-files' else 'a' * 40 + '\n'

        with patch.object(exporter.subprocess, 'run', side_effect=command), patch.object(exporter.subprocess, 'check_output', side_effect=read):
            exporter.export(root, Path(temporary) / 'target', output)

    @staticmethod
    def files(directory):
        """The content and modification time of each file under directory."""
        return {str(path.relative_to(directory)): (path.read_bytes(), path.stat().st_mtime_ns) for path in directory.rglob('*') if path.is_file()}

    def test_a_later_export_into_the_same_target_gives_cargo_the_same_directory_and_flags(self):
        """Cargo rebuilds every crate when its compiler flags change, and the flags name the directory it builds in."""
        with tempfile.TemporaryDirectory() as temporary:
            builds = []
            for checkout in ['first', 'second']:
                root = Path(temporary) / checkout / 'source'
                write_sources(root)
                self.exported_with(root, temporary, Path(temporary) / 'engine', [],
                                   lambda directory, env: builds.append((directory, env['CARGO_ENCODED_RUSTFLAGS'])))
            self.assertEqual(len(builds), 4)
            self.assertEqual(set(builds), {builds[0]})
            directory = builds[0][0]
            self.assertEqual(directory, directory.resolve())
            self.assertTrue(directory.is_relative_to((Path(temporary) / 'target').resolve()))

    def test_a_later_export_rewrites_only_the_sources_that_changed(self):
        """Cargo rebuilds a crate whose source is newer than its last build. A fresh checkout's files are all
        new, so a file whose bytes haven't changed keeps the time of the export that first captured it."""
        with tempfile.TemporaryDirectory() as temporary:
            first = Path(temporary) / 'first/source'
            write_sources(first)
            (first / 'crates/lpm-env/src/removed.rs').write_text('removed')
            (first / 'crates/lpm-env/src/module.rs').write_text('a file that becomes a directory')
            (first / 'crates/lpm-env/src/nested').mkdir()
            (first / 'crates/lpm-env/src/nested/inner.rs').write_text('a directory that becomes a file')
            builds = []
            self.exported_with(first, temporary, Path(temporary) / 'engine', [], lambda directory, env: builds.append(directory))
            directory = builds[0]
            self.assertIn('crates/lpm-env/src/removed.rs', self.files(directory))

            (directory / 'crates/lpm-env/src/link.rs').symlink_to(first / 'crates/lpm-env/src/lib.rs')
            (directory / 'crates/linked').symlink_to(first / 'crates/lpm-env', target_is_directory=True)
            long_ago = 1_000_000_000 * 10**9
            for path in directory.rglob('*'):
                if path.is_file():
                    exporter.os.utime(path, ns=(long_ago, long_ago))
            second = Path(temporary) / 'second/source'
            write_sources(second)
            (second / 'crates/lpm-env-source/src/lib.rs').write_text('changed')
            (second / 'crates/lpm-env/src/added.rs').write_text('added')
            (second / 'crates/lpm-env/src/module.rs').mkdir()
            (second / 'crates/lpm-env/src/module.rs/inner.rs').write_text('now a directory')
            (second / 'crates/lpm-env/src/nested').write_text('now a file')
            seen = []
            self.exported_with(second, temporary, Path(temporary) / 'engine', [], lambda directory, env: seen.append(self.files(directory)))

            self.assertEqual(seen[0], seen[1])
            self.assertEqual({name: content for name, (content, _) in seen[0].items()},
                             {name: content for name, (content, _) in self.files(second).items()})
            rewritten = {name for name, (_, modified) in seen[0].items() if modified != long_ago}
            self.assertEqual(rewritten, {'crates/lpm-env-source/src/lib.rs', 'crates/lpm-env/src/added.rs',
                                         'crates/lpm-env/src/module.rs/inner.rs', 'crates/lpm-env/src/nested'})
            for name in rewritten:
                self.assertGreater(seen[0][name][1], long_ago)

    def test_builds_and_provenance_use_the_toolchain_the_revision_pins(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            built = []
            self.exported_with(root, temporary, output, built)
            self.assertEqual(len(built), 10)
            self.assertEqual(set(built), {'+' + FULL_PINNED_TOOLCHAIN})
            prov = json.loads((output / 'provenance.json').read_text())
            self.assertEqual(prov['toolchain'], PINNED_TOOLCHAIN)
            self.assertEqual(prov['host'], 'aarch64-apple-darwin')
            self.assertEqual(prov['deploymentTargets'], DEPLOYMENT_TARGETS)
            self.assertNotIn('cToolchain', prov)

    def test_a_toolchain_without_an_exact_release_stops_the_export_before_any_build(self):
        for text in ['[toolchain]\nchannel = "stable"\n', '[toolchain]\nchannel = "1.99"\n', '[toolchain]\ncomponents = ["clippy"]\n', 'channel = [', None]:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / 'source'
                write_sources(root)
                toolchain_file = root / 'rust-toolchain.toml'
                if text is None:
                    toolchain_file.unlink()
                else:
                    toolchain_file.write_text(text)
                output = Path(temporary) / 'engine'
                built = []
                with self.assertRaisesRegex(RuntimeError, 'exact Rust release'):
                    self.exported_with(root, temporary, output, built)
                self.assertEqual(built, [])
                self.assertFalse(output.exists())

    def test_less_than_10_gib_free_on_the_target_volume_stops_the_export_before_any_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            (output / 'LPMEnv.xcframework').mkdir(parents=True)
            (output / 'LPMEnv.xcframework/old').write_bytes(b'old bundle')
            builds = []
            with patch.object(exporter.shutil, 'disk_usage', return_value=DiskUsage(1024 * GIB, 1014 * GIB + 1, 10 * GIB - 1)) as disk_usage:
                with self.assertRaisesRegex(RuntimeError, 'At least 10 GiB free is required on the Cargo target volume'):
                    self.exported_with(root, temporary, output, [], lambda directory, env: builds.append(directory))
            disk_usage.assert_called_once_with((Path(temporary) / 'target').resolve() / 'env-engine-export')
            self.assertEqual(builds, [])
            self.assertEqual(sorted(str(path.relative_to(output)) for path in output.rglob('*')), ['LPMEnv.xcframework', 'LPMEnv.xcframework/old'])
            self.assertEqual((output / 'LPMEnv.xcframework/old').read_bytes(), b'old bundle')

    def test_free_space_is_checked_again_before_each_target_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            builds = []
            free_before_each_build = [DiskUsage(1024 * GIB, 1014 * GIB, 10 * GIB), DiskUsage(1024 * GIB, 1014 * GIB + 1, 10 * GIB - 1)]
            with patch.object(exporter.shutil, 'disk_usage', side_effect=free_before_each_build):
                with self.assertRaisesRegex(RuntimeError, 'At least 10 GiB free is required on the Cargo target volume'):
                    self.exported_with(root, temporary, output, [], lambda directory, env: builds.append(directory))
            self.assertEqual(len(builds), 1)
            self.assertFalse(output.exists())

    def test_concurrent_source_changes_reject_publication(self):
        self.scenario('mutation')

    def test_packaging_failure_preserves_existing_bundle_and_provenance(self):
        self.scenario('packaging')

    def test_frozen_source_remapping_uses_the_canonical_directory(self):
        self.scenario('canonical')

    def test_packaging_receives_the_deterministic_build_environment(self):
        self.scenario('environment')

    def test_remapping_keeps_paths_with_spaces_in_single_compiler_arguments(self):
        self.scenario('remap-spaces')

    def test_remapping_covers_a_cargo_home_reached_through_a_symlink_as_cargo_names_it(self):
        self.scenario('cargo-home-alias')

    def test_archive_stripping_uses_the_pinned_rust_llvm_tools(self):
        self.scenario('pinned-strip')

    def test_a_library_naming_the_toolchain_the_cargo_home_the_target_or_the_home_folder_is_never_published(self):
        for failure in ['local-sysroot', 'local-cargo-home', 'local-target', 'local-home']:
            with self.subTest(failure=failure):
                self.scenario(failure)

    def test_a_toolchain_s_own_library_sources_build_as_the_paths_its_standard_library_was_built_with(self):
        """rustc writes the library sources a toolchain has in place of /rustc/<commit>, its standard library's path."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            flags = []
            self.exported_with(root, temporary, Path(temporary) / 'engine', [],
                               lambda directory, env: flags.append(env['CARGO_ENCODED_RUSTFLAGS'].split('\x1f')))
            remaps = library_sources_remaps(Path(temporary) / 'sysroot')
            self.assertEqual(len(flags), 2)
            for each in flags:
                self.assertEqual(each[-len(remaps):], remaps)

    def test_a_rustc_that_doesn_t_name_its_commit_stops_the_export_before_any_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            builds = []
            with patch.dict(globals(), {'RUSTC_VERSION': 'rustc 1.23.4 (cccccccc 2026-01-01)\nhost: aarch64-apple-darwin\n'}):
                with self.assertRaisesRegex(RuntimeError, 'rustc -vV'):
                    self.exported_with(root, temporary, output, [], lambda directory, env: builds.append(directory))
            self.assertEqual(builds, [])
            self.assertFalse(output.exists())



class ThirdPartyNoticeTests(unittest.TestCase):
    def test_linked_packages_are_every_target_s_build_without_workspace_members(self):
        ffi, env = package('lpm-env-ffi', source=None), package('lpm-env', source=None)
        serde, libc, foundation = package('serde'), package('libc'), package('core-foundation')
        packages = [ffi, env, serde, libc, foundation]
        builds = [tree(ffi, env, serde, libc), tree(ffi, env, serde, foundation) + repeated(serde, env)]
        self.assertEqual([entry['name'] for entry in exporter.linked_packages([metadata(packages, {})] * 2, builds)], ['core-foundation', 'libc', 'serde'])

    def test_a_proc_macro_line_stops_the_notices(self):
        """`--edges no-proc-macro` leaves proc macros out of the tree; Cargo marks one it does list."""
        ffi, derive = package('lpm-env-ffi', source=None), package('serde_derive', proc_macro=True)
        with self.assertRaisesRegex(RuntimeError, 'serde_derive 1.0.0'):
            exporter.linked_packages([metadata([ffi, derive], {})], [tree(ffi, derive)])

    def test_linked_packages_leave_out_a_crate_only_the_whole_workspace_s_features_reach(self):
        ffi, getrandom, rand_core = package('lpm-env-ffi', source=None), package('getrandom'), package('rand_core')
        graph = metadata([ffi, getrandom, rand_core], {ffi['id']: [(getrandom['id'], None)], getrandom['id']: [(rand_core['id'], None)]})
        self.assertEqual([entry['name'] for entry in exporter.linked_packages([graph], [tree(ffi, getrandom)])], ['getrandom'])

    def test_linked_packages_include_a_crate_patched_from_a_directory_outside_the_workspace(self):
        ffi, backup = package('lpm-env-ffi', source=None), package('lpm-env-backup', source=None)
        vendored = package('zxcvbn', version='3.1.1', source=None, directory=Path('/repository/vendor/zxcvbn'))
        graph = metadata([ffi, backup, vendored], {}, workspace=[ffi['id'], backup['id']])
        self.assertEqual([entry['name'] for entry in exporter.linked_packages([graph], [tree(ffi, backup, vendored)])], ['zxcvbn'])

    def test_a_patched_crate_and_the_registry_release_it_replaces_are_told_apart_by_source(self):
        ffi = package('lpm-env-ffi', source=None)
        released = package('zxcvbn', version='3.1.1')
        patched = dict(package('zxcvbn', version='3.1.1', source=None, directory=Path('/repository/vendor/zxcvbn')), id='zxcvbn patched')
        graph = metadata([ffi, released, patched], {}, workspace=[ffi['id']])
        self.assertEqual([entry['id'] for entry in exporter.linked_packages([graph], [tree(ffi, patched) + repeated(patched)])], ['zxcvbn patched'])
        self.assertEqual([entry['id'] for entry in exporter.linked_packages([graph], [tree(ffi, released) + repeated(released)])], [released['id']])

    def test_a_tree_that_is_empty_or_does_not_start_at_the_engine_stops_the_notices(self):
        ffi, serde = package('lpm-env-ffi', source=None), package('serde')
        graph = metadata([ffi, serde], {})
        for build in ['', tree(serde, ffi)]:
            with self.subTest(build=build), self.assertRaisesRegex(RuntimeError, 'lpm-env-ffi'):
                exporter.linked_packages([graph], [build])

    def test_a_line_s_source_must_match_the_package_even_when_one_package_has_its_name_and_version(self):
        ffi = package('lpm-env-ffi', source=None)
        released = package('zxcvbn', version='3.1.1')
        patched = package('zxcvbn', version='3.1.1', source=None, directory=Path('/repository/vendor/zxcvbn'))
        elsewhere = package('zxcvbn', version='3.1.1', source=None, directory=Path('/elsewhere/zxcvbn'))
        released_at_the_patch = package('zxcvbn', version='3.1.1', directory=Path('/repository/vendor/zxcvbn'))
        for listed, built in [(released, patched), (patched, released), (patched, elsewhere), (released_at_the_patch, patched)]:
            with self.subTest(listed=listed['manifest_path'], built=built['manifest_path']), self.assertRaisesRegex(RuntimeError, 'zxcvbn 3.1.1'):
                exporter.linked_packages([metadata([ffi, listed], {}, workspace=[ffi['id']])], [tree(ffi, built)])

    def test_linked_packages_read_a_name_outside_ascii(self):
        ffi, local = package('lpm-env-ffi', source=None), package('café', version='1.2.3-beta.2+build.9', source=None, directory=Path('/repository/vendor/café'))
        self.assertEqual([entry['name'] for entry in exporter.linked_packages([metadata([ffi, local], {}, workspace=[ffi['id']])], [tree(ffi, local)])], ['café'])

    def test_a_line_two_packages_still_match_stops_the_notices(self):
        ffi = package('lpm-env-ffi', source=None)
        first = dict(package('forked', source='git+https://example.com/one#1'), id='forked one')
        second = dict(package('forked', source='git+https://example.com/two#2'), id='forked two')
        with self.assertRaisesRegex(RuntimeError, 'forked 1.0.0'):
            exporter.linked_packages([metadata([ffi, first, second], {})], [tree(ffi) + 'forked v1.0.0 (https://example.com/one#1)\n'])

    def test_a_build_package_the_metadata_lacks_or_an_unreadable_line_stops_the_notices(self):
        ffi = package('lpm-env-ffi', source=None)
        graph = metadata([ffi], {})
        with self.assertRaisesRegex(RuntimeError, 'ghost 1.0.0'):
            exporter.linked_packages([graph], [tree(ffi, package('ghost'))])
        with self.assertRaisesRegex(RuntimeError, 'Unexpected `cargo tree` line'):
            exporter.linked_packages([graph], [tree(ffi) + '[build-dependencies]\n'])

    def test_license_texts_are_every_notice_file_without_apache_when_mit_alone_applies(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'LICENSE-MIT').write_bytes(b'Copyright Alice\r\n\r\nPermission is hereby granted.  \r\n')
            (directory / 'LICENSE-APACHE').write_text(APACHE)
            (directory / 'NOTICE').write_text('Alice wrote this.\n')
            (directory / 'README.md').write_text('not a notice')
            (directory / 'terms.txt').write_text('declared terms')
            dual = package('dual', license='MIT OR Apache-2.0', directory=directory)
            self.assertEqual(exporter.license_texts(dual, MIT_TEXT), ['Copyright Alice\n\nPermission is hereby granted.', 'Alice wrote this.'])
            for license in ['Apache-2.0', '(MIT OR Apache-2.0) AND Unicode-3.0']:
                with self.subTest(license=license):
                    texts = exporter.license_texts(package('kept', license=license, directory=directory), MIT_TEXT)
                    self.assertIn(APACHE.strip(), texts)
            declared = package('declared', license=None, directory=directory, license_file='terms.txt')
            self.assertIn('declared terms', exporter.license_texts(declared, MIT_TEXT))
            (directory / 'LICENSE-MIT').unlink()
            self.assertIn(APACHE.strip(), exporter.license_texts(dual, MIT_TEXT), 'without an MIT text, the Apache one stays')

    def test_a_package_without_license_files_gets_the_mit_text_only_when_it_offers_mit(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            named = package('named', license='MIT OR Apache-2.0', directory=directory, authors=['Alice <alice@example.invalid>'])
            self.assertEqual(exporter.license_texts(named, MIT_TEXT), ['MIT License\n\nCopyright (c) Alice <alice@example.invalid>\n\nPermission is hereby granted, free of charge.'])
            anonymous = package('anonymous', license='MIT', directory=directory)
            self.assertIn('Copyright (c) the anonymous authors', exporter.license_texts(anonymous, MIT_TEXT)[0])
            with self.assertRaisesRegex(RuntimeError, 'bsd-only 1.0.0 ships no license text'):
                exporter.license_texts(package('bsd-only', license='BSD-3-Clause', directory=directory), MIT_TEXT)

    def test_notices_list_every_crate_write_each_text_once_and_escape_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            shared, own = Path(temporary) / 'shared', Path(temporary) / 'own'
            for directory, text in [(shared, 'Permission is hereby granted <to all> & sundry.'), (own, 'Unicode terms')]:
                directory.mkdir()
                (directory / 'LICENSE').write_text(text)
            packages = [package('alpha', directory=shared), package('beta', directory=shared), package('gamma', license='Unicode-3.0', directory=own)]
            notices = exporter.third_party_notices(packages, MIT_TEXT, [b'# EFF wordlist\r\nCC BY 3.0 US\r\n'], STD_NOTICE)
            self.assertEqual(notices.count('Permission is hereby granted &lt;to all&gt; &amp; sundry.'), 1)
            self.assertIn('<b>alpha</b> 1.0.0, MIT, source https://crates.io/crates/alpha/1.0.0, texts <a href="#text-1">1</a>', notices)
            self.assertIn('<b>beta</b> 1.0.0, MIT, source https://crates.io/crates/beta/1.0.0, texts <a href="#text-1">1</a>', notices)
            self.assertIn('<b>gamma</b> 1.0.0, Unicode-3.0, source https://crates.io/crates/gamma/1.0.0, texts <a href="#text-2">2</a>', notices)
            patched = exporter.third_party_notices([package('zxcvbn', version='3.1.1', source=None, directory=shared)], MIT_TEXT, [], STD_NOTICE)
            self.assertIn('<b>zxcvbn</b> 3.1.1, MIT, source https://crates.io/crates/zxcvbn/3.1.1 with changes by LPM, texts <a href="#text-1">1</a>', patched)
            fetched = exporter.third_party_notices([package('forked', source='git+https://example.com/forked?rev=1#ab12', directory=shared),
                                                    package('mirrored', source='registry+https://example.com/index', directory=shared)], MIT_TEXT, [], STD_NOTICE)
            self.assertIn('<b>forked</b> 1.0.0, MIT, source git+https://example.com/forked?rev=1#ab12, texts', fetched)
            self.assertIn('<b>mirrored</b> 1.0.0, MIT, source registry+https://example.com/index, texts', fetched)
            self.assertNotIn('crates.io', fetched.split('<h2>Crate license texts</h2>')[0])
            self.assertIn('<h2>Data</h2>\n<pre># EFF wordlist\nCC BY 3.0 US</pre>', notices)
            self.assertIn('<h1>Copyright notices for The Rust Standard Library</h1>', notices)
            self.assertNotIn('<title>std</title>', notices)
            self.assertEqual(notices, exporter.third_party_notices(packages, MIT_TEXT, [b'# EFF wordlist\r\nCC BY 3.0 US\r\n'], STD_NOTICE))
            self.assertNotIn('<h2>Data</h2>', exporter.third_party_notices(packages, MIT_TEXT, [], STD_NOTICE))
            with self.assertRaisesRegex(RuntimeError, 'standard library notices'):
                exporter.third_party_notices(packages, MIT_TEXT, [], '<html>no body</html>')


class ConcurrentEngineExportTests(unittest.TestCase):
    def test_shared_target_exports_keep_both_slices_from_their_own_sources(self):
        import sys
        import time
        import shutil
        child = r'''
import collections, importlib.util, json, pathlib, shutil, subprocess, sys, time
script, root, target, output, signal, sysroot = map(pathlib.Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location('exporter', script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
usage = collections.namedtuple('usage', 'total used free')
module.shutil.disk_usage = lambda path: usage(1 << 40, 0, 1 << 40)
marker = (root / 'crates/lpm-env/src/lib.rs').read_text()
paths = b'\0'.join(str(path.relative_to(root)).encode() for path in root.rglob('*') if path.is_file()) + b'\0'
engine_metadata = json.dumps({"packages": [{"id": "ffi", "name": "lpm-env-ffi", "version": "1.0.0", "source": None, "targets": [], "manifest_path": str(root / 'crates/lpm-env-ffi/Cargo.toml')}], "workspace_members": ["ffi"], "resolve": {"nodes": [{"id": "ffi", "deps": []}]}})
engine_tree = 'lpm-env-ffi v1.0.0 (' + str(root / 'crates/lpm-env-ffi') + ')\n'
def stub_check_output(args, **kwargs):
    if args[0] == 'rustc':
        if '--print' in args:
            kind = args[args.index('--print') + 1]
            if kind == 'sysroot':
                return str(sysroot) + '\n'
            if kind == 'deployment-target':
                return 'deployment_target=' + ('11.0' if args[-1] == 'aarch64-apple-darwin' else '10.12') + '\n'
        return 'host: aarch64-apple-darwin\ncommit-hash: ' + 'c' * 40 + '\n'
    if args[0] == 'otool':
        arch = args[args.index('-arch') + 1]
        return 'lib.a(obj.o):\nLoad command 0\n      cmd LC_BUILD_VERSION\n platform 1\n    minos ' + ('11.0' if arch == 'arm64' else '10.12') + '\n'
    if args[0] == 'cargo':
        return engine_tree if 'tree' in args else engine_metadata
    if args[1] == 'show':
        return (root / args[2].split(':', 1)[1]).read_bytes()
    if args[1] == 'ls-files':
        return paths
    return 'a' * 40 + '\n'
module.subprocess.check_output = stub_check_output
def command(args, **kwargs):
    if args[0] == 'cargo':
        library = pathlib.Path(kwargs['env']['CARGO_TARGET_DIR']) / args[-1] / 'release/liblpm_env_ffi.a'
        library.parent.mkdir(parents=True, exist_ok=True)
        library.write_bytes(marker.encode())
        if marker == 'A' and args[-1] == 'aarch64-apple-darwin':
            signal.touch()
            time.sleep(1)
    elif args[0] == 'lipo':
        pathlib.Path(args[-1]).write_bytes(pathlib.Path(args[2]).read_bytes() + pathlib.Path(args[3]).read_bytes())
    elif args[0] == 'xcodebuild':
        artifact = pathlib.Path(args[-1])
        artifact.mkdir()
        shutil.copyfile(args[args.index('-library')+1], artifact / 'library')
module.subprocess.run = command
module.export(root, target, output)
'''
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            script = Path(exporter.__file__)
            sources = []
            for marker in ['A', 'B']:
                root = parent / marker
                write_sources(root, marker)
                sources.append(root)
            signal = parent / 'first-slice-built'
            target = parent / 'shared-target'
            sysroot = fake_sysroot(parent / 'sysroot')
            first = subprocess.Popen([sys.executable, '-B', '-c', child, str(script), str(sources[0]), str(target), str(parent/'out-A'), str(signal), str(sysroot)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            deadline = time.monotonic() + 5
            while not signal.exists() and time.monotonic() < deadline and first.poll() is None:
                time.sleep(0.01)
            self.assertTrue(signal.exists())
            second = subprocess.Popen([sys.executable, '-B', '-c', child, str(script), str(sources[1]), str(target), str(parent/'out-B'), str(signal), str(sysroot)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for process in [first, second]:
                stdout, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0, (stdout, stderr))
            self.assertEqual((parent/'out-A/LPMEnv.xcframework/library').read_bytes(), b'AA')
            self.assertEqual((parent/'out-B/LPMEnv.xcframework/library').read_bytes(), b'BB')
            for name in ['out-A', 'out-B']:
                provenance = json.loads((parent / name / 'provenance.json').read_text())
                self.assertEqual(provenance['abiVersion'], 7)
                notices = parent / name / exporter.NOTICES
                self.assertEqual(provenance['notices'], exporter.file_hash(notices))
                self.assertIn('Copyright notices for The Rust Standard Library', notices.read_text())
                bundled = parent / name / 'fixtures/companion/markers.json'
                self.assertEqual(bundled.read_text(), '{"marker": "' + name[-1] + '"}\n')
                self.assertEqual(provenance['fixtures'], {'fixtures/companion/markers.json': exporter.file_hash(bundled)})
                self.assertIn(str(exporter.FIXTURES / 'markers.json'), provenance['sources'])


class MultiLibraryAndReproducibilityTests(unittest.TestCase):
    def _write_library_sources(self, root, library):
        spec = exporter.library_spec(library)
        manifests = {
            'rust-toolchain.toml': '[toolchain]\nchannel = "' + PINNED_TOOLCHAIN + '"\n',
            'Cargo.toml': '[workspace.dependencies]\n',
            str(spec.crate_dir / 'Cargo.toml'): '[dependencies]\n',
        }
        for name, text in manifests.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (root / 'Cargo.lock').write_text('version = 4\n')
        script = root / 'scripts/export-env-engine.py'
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text('# stub\n')
        src = root / spec.crate_dir / 'src/lib.rs'
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text('pub fn ok() {}\n')
        header = root / spec.header_relpath
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text('#define ' + spec.abi_define + ' 1u\n')

    def _run_library_export(self, library, temporary, extra_env=None, host='aarch64-apple-darwin', otool_override=None, verify_provenance=None, xcode_version='Xcode 16.2\nBuild version 16C5032a\n'):
        spec = exporter.library_spec(library)
        root = Path(temporary) / ('src-' + library)
        self._write_library_sources(root, library)
        output = Path(temporary) / ('out-' + library)
        sysroot = fake_sysroot(Path(temporary) / ('sysroot-' + library))
        paths = b'\0'.join(str(path.relative_to(root)).encode() for path in root.rglob('*') if path.is_file()) + b'\0'
        pkg = package(spec.crate, source=None, directory=root / spec.crate_dir)
        meta_json = json.dumps(metadata([pkg], {}))
        tree_txt = tree(pkg)
        captured_build_envs = {}
        probed_commands = []

        def command(args, **kwargs):
            if args[0] == 'cargo':
                target = args[args.index('--target') + 1]
                captured_build_envs[target] = dict(kwargs['env'])
                lib = Path(kwargs['env']['CARGO_TARGET_DIR']) / target / 'release' / spec.staticlib_filename
                lib.parent.mkdir(parents=True, exist_ok=True)
                lib.write_bytes(b'archive')
            elif args[0] == 'lipo':
                Path(args[-1]).write_bytes(b'universal')
            elif args[0] == 'xcodebuild':
                artifact = Path(args[-1])
                artifact.mkdir()
                (artifact / 'library').write_bytes(b'xcframework')

        def read(args, **kwargs):
            probed_commands.append(args[0])
            if args[:2] == ['git', 'show']:
                return (root / args[2].split(':', 1)[1]).read_bytes()
            if args[0] == 'rustc':
                if '--print' in args:
                    return stub_rustc_output(args, sysroot)
                return 'rustc 1.23.4 (cccccccc 2026-01-01)\nhost: ' + host + '\ncommit-hash: ' + RUSTC_COMMIT + '\n'
            if args[0] == 'otool':
                return otool_override(args) if otool_override else stub_otool_output(args)
            if args[0] == 'xcodebuild':
                return xcode_version
            if args[0] == '/usr/bin/clang':
                return 'Apple clang version 16.0.0 (clang-1600.0.26.6)\nTarget: arm64-apple-darwin\n'
            if args[0] == 'xcrun':
                self.assertEqual(args, ['xcrun', '--sdk', 'macosx', '--show-sdk-version'])
                return '15.2\n'
            if args[0] == 'cargo':
                return tree_txt if 'tree' in args else meta_json
            return paths if args[1] == 'ls-files' else 'a' * 40 + '\n'

        env_patch = dict(extra_env or {})
        with patch.dict(exporter.os.environ, env_patch), patch.object(exporter.subprocess, 'run', side_effect=command), patch.object(exporter.subprocess, 'check_output', side_effect=read):
            exporter.export(root, Path(temporary) / ('target-' + library), output, library=library, verify_provenance=verify_provenance)
        return output, captured_build_envs, probed_commands

    def test_build_env_sets_per_target_deployment_target_pinned_c_tools_aws_lc_flags_and_drops_sdkroot(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, build_envs, probed = self._run_library_export(
                'LPMAgentCore',
                temporary,
                extra_env={'SDKROOT': '/Library/Developer/CommandLineTools/SDKs/MacOSX14.sdk'},
            )
            self.assertEqual(build_envs['aarch64-apple-darwin']['MACOSX_DEPLOYMENT_TARGET'], '11.0')
            self.assertEqual(build_envs['x86_64-apple-darwin']['MACOSX_DEPLOYMENT_TARGET'], '10.12')
            for target_env in build_envs.values():
                self.assertEqual(target_env['CC'], '/usr/bin/clang')
                self.assertEqual(target_env['CXX'], '/usr/bin/clang++')
                self.assertEqual(target_env['AR'], '/usr/bin/ar')
                self.assertEqual(target_env['AWS_LC_SYS_USE_SYSTEM'], '0')
                self.assertEqual(target_env['AWS_LC_SYS_CMAKE_BUILDER'], '0')
                self.assertNotIn('SDKROOT', target_env)
            # Pure-Rust LPMAgentCore must never probe Xcode/clang/SDK or record cToolchain.
            self.assertNotIn('xcodebuild', probed)
            self.assertNotIn('/usr/bin/clang', probed)
            self.assertNotIn('xcrun', probed)
            prov = json.loads((output / 'provenance.json').read_text())
            self.assertEqual(prov['library'], 'LPMAgentCore')
            self.assertEqual(prov['abiVersion'], 1)
            self.assertNotIn('cToolchain', prov)
            self.assertNotIn('fixtures', prov)
            self.assertTrue((output / 'LPMAgentCore.xcframework').is_dir())

    def test_non_arm64_host_is_refused_before_any_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, 'aarch64-apple-darwin host toolchain'):
                self._run_library_export('LPMAgentCore', temporary, host='x86_64-apple-darwin')

    def test_post_objcopy_min_os_guard_rejects_mismatched_or_missing_member_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            bad_otool = lambda args: 'lib.a(a.o):\nLoad command 0\n      cmd LC_BUILD_VERSION\n platform 1\n    minos 14.0\n'
            with self.assertRaisesRegex(RuntimeError, 'Mach-O minimum macOS version mismatch'):
                self._run_library_export('LPMRelayCore', temporary, otool_override=bad_otool)

            missing_member_otool = lambda args: (
                'lib.a(good.o):\nLoad command 0\n      cmd LC_BUILD_VERSION\n platform 1\n    minos 11.0\n'
                'lib.a(asm_without_ver.o):\nLoad command 0\n      cmd LC_SEGMENT_64\n'
            )
            with self.assertRaisesRegex(RuntimeError, 'missing minimum macOS version.*asm_without_ver.o'):
                self._run_library_export('LPMRelayCore', temporary, otool_override=missing_member_otool)

    def test_relay_core_records_c_toolchain_provenance_and_verifies_automatically_on_rebuild(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, _, _ = self._run_library_export('LPMRelayCore', temporary)
            prov_path = output / 'provenance.json'
            prov = json.loads(prov_path.read_text())
            self.assertEqual(prov['library'], 'LPMRelayCore')
            self.assertEqual(prov['cToolchain'], {
                'xcode': 'Xcode 16.2 / Build version 16C5032a',
                'clang': 'Apple clang version 16.0.0 (clang-1600.0.26.6)',
                'sdk': '15.2',
            })
            # Matching toolchain passes --verify-provenance AND automatic rebuild check.
            self._run_library_export('LPMRelayCore', temporary, verify_provenance=prov_path)
            # Pure-Rust verify-provenance also validates library name mismatch!
            with self.assertRaisesRegex(RuntimeError, 'Build environment does not match recorded provenance'):
                self._run_library_export('LPMAgentCore', temporary, verify_provenance=prov_path)
            # Different Xcode build fails automatically when rebuilding over existing output/provenance.json.
            with self.assertRaisesRegex(RuntimeError, 'Build environment does not match recorded provenance'):
                self._run_library_export(
                    'LPMRelayCore',
                    temporary,
                    xcode_version='Xcode 16.3\nBuild version 16E140\n',
                )

    def test_pure_rust_library_guard_refuses_c_crates_native_links_and_build_deps(self):
        spec = exporter.library_spec('LPMAgentCore')
        with self.assertRaisesRegex(RuntimeError, 'links C crates: aws-lc-sys'):
            exporter.verify_pure_rust_packages(spec, [package('aws-lc-sys', version='0.1.0')])

        # Any unknown `-sys` crate declaring a Cargo `links` attribute is also refused.
        native_pkg = dict(package('custom-native-sys', version='0.1.0'), links='custom_native')
        with self.assertRaisesRegex(RuntimeError, 'links C crates: custom-native-sys'):
            exporter.verify_pure_rust_packages(spec, [native_pkg])

        # Activated build-dependencies (e.g. optional `cc`) in cargo metadata resolve graph are refused.
        meta_with_cc = [{
            'packages': [
                {'id': 'root', 'name': 'lpm-agent-ffi', 'links': None},
                {'id': 'sig', 'name': 'signal-hook', 'links': None},
                {'id': 'cc_pkg', 'name': 'cc', 'links': None},
            ],
            'resolve': {
                'nodes': [
                    {'id': 'root', 'deps': [{'pkg': 'sig', 'dep_kinds': [{'kind': None}]}]},
                    {'id': 'sig', 'deps': [{'pkg': 'cc_pkg', 'dep_kinds': [{'kind': 'build'}]}]},
                    {'id': 'cc_pkg', 'deps': []},
                ],
            },
        }]
        with self.assertRaisesRegex(RuntimeError, 'links C crates: cc'):
            exporter.verify_pure_rust_packages(spec, [], metadata_documents=meta_with_cc)

        # Truncated provenance missing required keys fails verification.
        with tempfile.TemporaryDirectory() as temporary:
            truncated = Path(temporary) / 'provenance.json'
            truncated.write_text(json.dumps({'toolchain': '1.23.4'}))
            with self.assertRaisesRegex(RuntimeError, 'library: expected None.*host: expected None'):
                exporter.verify_provenance_matches(
                    truncated,
                    spec,
                    '1.23.4',
                    'aarch64-apple-darwin',
                    {'aarch64-apple-darwin': '11.0', 'x86_64-apple-darwin': '10.12'},
                    None,
                )

    def test_every_exported_library_ships_swift_modulemap_for_its_c_header(self):
        repo_root = Path(__file__).resolve().parents[2]
        for name, spec in exporter.LIBRARIES.items():
            modulemap = repo_root / spec.header_relpath.parent / 'module.modulemap'
            self.assertTrue(modulemap.is_file(), f'missing {modulemap}')
            content = modulemap.read_text()
            self.assertIn(f'module {name}', content)
            self.assertIn(f'header "{spec.header_relpath.name}"', content)

    def test_non_env_xcframeworks_namespace_headers_so_modulemaps_never_collide(self):
        with tempfile.TemporaryDirectory() as temporary:
            out_dir, _, _ = self._run_library_export('LPMAgentCore', temporary)
            self.assertTrue((out_dir / 'LPMAgentCore.xcframework').is_dir())

    def test_export_uses_pinned_sysroot_cargo_and_clears_rustc_wrappers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            write_sources(root)
            output = Path(temporary) / 'engine'
            paths = b'\0'.join(str(path.relative_to(root)).encode() for path in root.rglob('*') if path.is_file()) + b'\0'
            sysroot = fake_sysroot(Path(temporary) / 'sysroot')
            (sysroot / 'bin').mkdir(parents=True, exist_ok=True)
            sysroot_cargo = sysroot / 'bin/cargo'
            sysroot_rustc = sysroot / 'bin/rustc'
            sysroot_cargo.write_text('#!/bin/sh\n')
            sysroot_rustc.write_text('#!/bin/sh\n')
            seen_build_calls = []

            def command(args, **kwargs):
                if args[0] == str(sysroot_cargo):
                    seen_build_calls.append((args, kwargs['env']))
                    library = Path(kwargs['env']['CARGO_TARGET_DIR']) / args[-1] / 'release/liblpm_env_ffi.a'
                    library.parent.mkdir(parents=True, exist_ok=True)
                    library.write_bytes(b'library')
                elif args[0] == 'lipo':
                    Path(args[-1]).write_bytes(b'library')
                elif args[0] == 'xcodebuild':
                    artifact = Path(args[-1])
                    artifact.mkdir()
                    (artifact / 'library').write_bytes(b'bundle')

            def read(args, **kwargs):
                if args[:2] == ['git', 'show']:
                    return (root / args[2].split(':', 1)[1]).read_bytes()
                if args[0] == 'rustc':
                    return stub_rustc_output(args, sysroot)
                if args[0] == 'otool':
                    return stub_otool_output(args)
                if args[0] == str(sysroot_cargo):
                    return engine_cargo(['cargo', '+' + FULL_PINNED_TOOLCHAIN, *args[1:]])
                return paths if args[1] == 'ls-files' else 'a' * 40 + '\n'

            with patch.object(exporter.subprocess, 'run', side_effect=command), patch.object(exporter.subprocess, 'check_output', side_effect=read):
                exporter.export(root, Path(temporary) / 'target', output)

            self.assertEqual(len(seen_build_calls), 2)
            for args, call_env in seen_build_calls:
                self.assertEqual(args[0], str(sysroot_cargo))
                self.assertEqual(args[1], 'build')
                self.assertEqual(call_env['RUSTC'], str(sysroot_rustc))
                self.assertEqual(call_env['RUSTC_WRAPPER'], '')
                self.assertEqual(call_env['RUSTC_WORKSPACE_WRAPPER'], '')


if __name__ == '__main__':
    unittest.main()
