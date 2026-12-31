#!/usr/bin/env node

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http2 from 'node:http2';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import zlib from 'node:zlib';

const ALLOWLIST_POSIX_ENV = ['PATH', 'LANG', 'LC_ALL', 'TZ'];
const ALLOWLIST_WIN32_ENV = [
  'PATH',
  'SystemRoot',
  'ComSpec',
  'PATHEXT',
  'WINDIR',
  'SystemDrive',
  'NUMBER_OF_PROCESSORS',
  'PROCESSOR_ARCHITECTURE',
  'LANG',
  'LC_ALL',
  'TZ',
];

function parseArgs(argv) {
  const opts = {
    lpmBin: null,
    profrawDir: null,
    workDir: null,
    keepWork: false,
    selfTest: false,
    quiet: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for ${arg}`);
      }
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case '--lpm-bin':
        opts.lpmBin = path.resolve(next());
        break;
      case '--profraw-dir':
        opts.profrawDir = path.resolve(next());
        break;
      case '--work-dir':
        opts.workDir = path.resolve(next());
        break;
      case '--keep-work':
        opts.keepWork = true;
        break;
      case '--self-test':
        opts.selfTest = true;
        break;
      case '--quiet':
        opts.quiet = true;
        break;
      case '-h':
      case '--help':
        console.log(
          [
            'Usage: node scripts/release/pgo-train.mjs --lpm-bin <path> [options]',
            '',
            'Runs a hermetic, offline PGO training workload against a local HTTPS + HTTP/2',
            'synthetic npm registry on localhost (single-package + workspace monorepo with catalogs',
            'across cold, fresh-warm, ci-warm, ci-cold, up-to-date, why, run, and startup paths).',
            '',
            'Options:',
            '  --lpm-bin PATH         Executable to train',
            '  --profraw-dir DIR      Directory for LLVM_PROFILE_FILE (*.profraw)',
            '  --work-dir DIR         Scratch directory (default: temporary directory)',
            '  --keep-work            Preserve scratch directory on exit',
            '  --quiet                Suppress per-step progress output',
            '  --self-test            Run built-in unit checks without running lpm',
          ].join('\n'),
        );
        process.exit(0);
      default:
        throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function buildTrainingEnv({ hostEnv, fakeHome, lpmHome, profrawDir = null, platform = process.platform }) {
  const isWin = platform === 'win32';
  const allowlist = isWin ? ALLOWLIST_WIN32_ENV : ALLOWLIST_POSIX_ENV;
  const env = {};

  if (isWin) {
    const byUpper = new Map();
    for (const [k, v] of Object.entries(hostEnv)) {
      if (v !== undefined) {
        byUpper.set(k.toUpperCase(), [k, v]);
      }
    }
    for (const key of allowlist) {
      const hit = byUpper.get(key.toUpperCase());
      if (hit) {
        env[hit[0]] = hit[1];
      }
    }
  } else {
    for (const key of allowlist) {
      if (hostEnv[key] !== undefined) {
        env[key] = hostEnv[key];
      }
    }
  }

  const tmpDir = path.join(fakeHome, 'tmp');
  env.HOME = fakeHome;
  env.USERPROFILE = fakeHome;
  env.XDG_CONFIG_HOME = path.join(fakeHome, '.config');
  env.XDG_CACHE_HOME = path.join(fakeHome, '.cache');
  env.XDG_DATA_HOME = path.join(fakeHome, '.local', 'share');
  env.TMPDIR = tmpDir;
  env.TEMP = tmpDir;
  env.TMP = tmpDir;
  if (isWin) {
    env.APPDATA = path.join(fakeHome, 'AppData', 'Roaming');
    env.LOCALAPPDATA = path.join(fakeHome, 'AppData', 'Local');
  }

  // Disable every network, keyring, telemetry, and update-check side channel so
  // training stays 100% offline and deterministic.
  env.LPM_HOME = lpmHome;
  env.LPM_NO_UPDATE_CHECK = '1';
  env.LPM_NPM_FIREWALL = 'off';
  env.LPM_SOCKET_FIREWALL = 'false';
  env.LPM_FORCE_FILE_AUTH = '1';
  env.LPM_FORCE_FILE_VAULT = '1';
  env.LPM_DISABLE_HOST_CLI_AUTH = '1';
  env.LPM_SIGSTORE_TUF_URL_OVERRIDE = 'off';
  env.LPM_DISABLE_TELEMETRY = '1';
  env.NO_COLOR = '1';

  if (profrawDir) {
    env.LLVM_PROFILE_FILE = path.join(profrawDir, 'lpm-%p-%m.profraw');
  }

  return env;
}

function writeOctal(buf, offset, length, value) {
  const encoded = value.toString(8).padStart(length - 1, '0');
  buf.write(encoded.slice(-(length - 1)), offset, length - 1, 'ascii');
  buf[offset + length - 1] = 0;
}

function createTarGz(files) {
  const chunks = [];
  for (const file of files) {
    const content = Buffer.isBuffer(file.content)
      ? file.content
      : Buffer.from(file.content, 'utf8');
    const nameBytes = Buffer.from(file.path, 'utf8');
    if (nameBytes.length > 100) {
      throw new Error(`Tar entry path exceeds 100 bytes: ${file.path}`);
    }
    const header = Buffer.alloc(512, 0);
    nameBytes.copy(header, 0);
    writeOctal(header, 100, 8, file.mode ?? 0o644);
    writeOctal(header, 108, 8, 0);
    writeOctal(header, 116, 8, 0);
    writeOctal(header, 124, 12, content.length);
    writeOctal(header, 136, 12, 1_700_000_000);
    header.fill(0x20, 148, 156);
    header[156] = '0'.charCodeAt(0);
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
    let checksum = 0;
    for (let i = 0; i < 512; i += 1) {
      checksum += header[i];
    }
    const sumStr = checksum.toString(8).padStart(6, '0');
    header.write(sumStr, 148, 6, 'ascii');
    header[154] = 0;
    header[155] = 0x20;
    chunks.push(header);
    chunks.push(content);
    const remainder = content.length % 512;
    if (remainder !== 0) {
      chunks.push(Buffer.alloc(512 - remainder, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(chunks), { level: 6 });
}

function renderHelperModule(pkgName, version) {
  const tag = JSON.stringify(`${pkgName}@${version}`);
  return `'use strict';

class DependencyGraphCache {
  constructor(limit = 128) {
    this.limit = limit;
    this.entries = new Map();
    this.hits = 0;
    this.misses = 0;
  }

  get(key) {
    if (!this.entries.has(key)) {
      this.misses += 1;
      return undefined;
    }
    const value = this.entries.get(key);
    this.entries.delete(key);
    this.entries.set(key, value);
    this.hits += 1;
    return value;
  }

  set(key, value) {
    if (this.entries.has(key)) {
      this.entries.delete(key);
    } else if (this.entries.size >= this.limit) {
      const oldest = this.entries.keys().next().value;
      this.entries.delete(oldest);
    }
    this.entries.set(key, value);
    return this;
  }

  snapshot() {
    return {
      tag: ${tag},
      size: this.entries.size,
      hits: this.hits,
      misses: this.misses,
      keys: Array.from(this.entries.keys()),
    };
  }
}

function normalizeOptions(input = {}) {
  const defaults = { strict: true, retries: 3, timeoutMs: 5000, label: ${tag} };
  const merged = Object.assign({}, defaults, input);
  const tags = Array.isArray(merged.tags) ? merged.tags.filter(Boolean).map(String) : [];
  return {
    strict: Boolean(merged.strict),
    retries: Math.max(0, Math.min(10, Number(merged.retries) || 0)),
    timeoutMs: Math.max(100, Number(merged.timeoutMs) || 5000),
    label: String(merged.label || ${tag}),
    tags,
  };
}

async function computeDigest(items, options) {
  const cfg = normalizeOptions(options);
  const cache = new DependencyGraphCache(64);
  const acc = [];
  for (let i = 0; i < items.length; i += 1) {
    const item = String(items[i]);
    const cached = cache.get(item);
    if (cached !== undefined) {
      acc.push(cached);
      continue;
    }
    const transformed = \`\${cfg.label}:\${i}:\${item.trim().toLowerCase()}\`;
    cache.set(item, transformed);
    acc.push(transformed);
  }
  return { count: acc.length, items: acc, stats: cache.snapshot() };
}

module.exports = {
  DependencyGraphCache,
  normalizeOptions,
  computeDigest,
  describe() {
    return ${tag};
  },
};
`;
}

function buildSyntheticCorpus() {
  const versions = [
    '1.0.0',
    '1.0.1',
    '1.1.0',
    '1.1.2',
    '1.2.0',
    '1.2.1',
    '1.2.2',
    '1.3.0-beta.1',
    '1.3.0',
    '1.3.1',
    '1.4.0',
    '1.4.2',
    '2.0.0-rc.1',
    '2.0.0',
    '2.0.1',
    '2.1.0',
  ];

  const specs = [];
  for (let i = 0; i < 18; i += 1) {
    specs.push({
      name: `leaf-${i}`,
      hasBin: i % 6 === 0,
      deps: {},
      peers: {},
    });
  }
  for (let i = 0; i < 16; i += 1) {
    const d1 = `leaf-${i}`;
    const d2 = `leaf-${(i + 3) % 18}`;
    const d3 = `leaf-${(i + 7) % 18}`;
    specs.push({
      name: `mid-${i}`,
      hasBin: i % 5 === 0,
      deps: {
        [d1]: '^1.2.0',
        [d2]: '~1.4.0',
        [d3]: '>=1.0.0 <2.0.0',
      },
      peers: {},
    });
  }
  for (let i = 0; i < 10; i += 1) {
    specs.push({
      name: `@acme/pkg-${i}`,
      hasBin: i % 4 === 0,
      deps: {
        [`mid-${i}`]: '^1.3.0 || ^2.0.0',
        [`mid-${(i + 4) % 16}`]: '^2.0.0',
        [`leaf-${(i + 1) % 18}`]: '=1.4.0',
      },
      peers: i >= 2 ? { '@acme/peer-host': '^2.0.0' } : {},
    });
  }
  specs.push({
    name: '@acme/peer-host',
    hasBin: true,
    deps: {
      'mid-0': '^2.0.0',
      'mid-1': '^1.4.0',
      'leaf-0': '^1.4.0',
    },
    peers: {},
  });
  specs.push({
    name: '@acme/peer-optional-host',
    hasBin: false,
    deps: {
      'leaf-4': '^1.4.0',
    },
    peers: {},
  });
  for (let i = 0; i < 6; i += 1) {
    specs.push({
      name: `@acme/peer-consumer-${i}`,
      hasBin: false,
      deps: {
        [`leaf-${(i + 2) % 14}`]: '^1.4.0',
      },
      peers: {
        '@acme/peer-host': i < 3 ? '^2.0.0' : '^1.4.0 || ^2.0.0',
        '@acme/peer-optional-host': '^2.0.0',
      },
      peerMeta: {
        '@acme/peer-optional-host': { optional: true },
      },
    });
  }
  specs.push({
    name: '@acme/legacy-peer-bridge',
    hasBin: false,
    deps: {
      '@acme/peer-host': '^1.4.0',
      '@acme/peer-consumer-3': '^2.0.0',
      '@acme/peer-consumer-4': '^2.0.0',
    },
    peers: {},
  });
  for (let i = 0; i < 8; i += 1) {
    specs.push({
      name: `app-lib-${i}`,
      hasBin: i % 3 === 0,
      deps: {
        [`@acme/pkg-${i}`]: '^2.0.0',
        [`mid-${(i + 6) % 16}`]: '^2.1.0',
        [`leaf-${(i + 9) % 18}`]: '>=1.2.0 <1.5.0',
      },
      peers: {
        '@acme/peer-host': '^2.0.0',
      },
    });
  }
  // Realistic multi-MB, multi-hundred-file package so PGO profiles WriterPool,
  // multi-MB libdeflate/inflate, large-buffer SHA-512, and direct-rename paths.
  specs.push({
    name: '@acme/heavy-framework',
    hasBin: true,
    heavy: true,
    deps: {
      '@acme/peer-host': '^2.0.0',
      'mid-0': '^2.0.0',
    },
    peers: {},
  });
  // Realistic 220-version packument so PGO profiles large metadata parsing,
  // gzip decompression, and ManifestProjection encode/decode hot paths.
  specs.push({
    name: '@acme/large-packument',
    hasBin: false,
    manyVersions: true,
    deps: {
      'leaf-0': '^1.4.0',
      'leaf-1': '^1.4.0',
    },
    peers: {},
  });
  // Prepare-only package (never executed on dependencies; trains hardlink path).
  specs.push({
    name: '@acme/prepare-only',
    hasBin: false,
    scripts: { prepare: 'echo should-not-run' },
    deps: { 'leaf-2': '^1.4.0' },
    peers: {},
  });
  // Scripted package (denied under --policy=deny; trains lifecycle metadata scan).
  specs.push({
    name: '@acme/scripted-dep',
    hasBin: false,
    scripts: { postinstall: 'node -e "process.exit(0)"' },
    deps: { 'leaf-3': '^1.4.0' },
    peers: {},
  });
  // Platform-incompatible optional package (trains OS/CPU pruning).
  specs.push({
    name: '@acme/other-os-opt',
    hasBin: false,
    os: ['sunos'],
    cpu: ['mips'],
    deps: {},
    peers: {},
  });
  // Package whose latest version is deprecated (trains deprecation warning/filtering).
  specs.push({
    name: '@acme/deprecated-latest',
    hasBin: false,
    deprecatedLatest: 'Use @acme/pkg-0 instead',
    deps: {},
    peers: {},
  });

  const heavyChunk = `${'export const chunk = "0123456789abcdef";\n'.repeat(320)}`;
  const manyVersionsList = [];
  for (let minor = 0; minor < 22; minor += 1) {
    for (let patch = 0; patch < 10; patch += 1) {
      manyVersionsList.push(`1.${minor}.${patch}`);
    }
  }
  manyVersionsList.push('2.0.0-rc.1', '2.1.0');

  const packages = new Map();
  const tarballs = new Map();

  for (const spec of specs) {
    const versionMap = {};
    const timeMap = {
      created: '2025-01-01T00:00:00.000Z',
      modified: '2025-12-01T00:00:00.000Z',
    };
    const safeName = spec.name.replace(/^@/, '').replace(/\//g, '-');
    const pkgVersions = spec.manyVersions ? manyVersionsList : versions;
    for (let vi = 0; vi < pkgVersions.length; vi += 1) {
      const version = pkgVersions[vi];
      const pkgJson = {
        name: spec.name,
        version,
        main: 'index.js',
        dependencies: spec.deps,
      };
      if (Object.keys(spec.peers).length > 0) {
        pkgJson.peerDependencies = spec.peers;
      }
      if (spec.peerMeta) {
        pkgJson.peerDependenciesMeta = spec.peerMeta;
      }
      if (spec.scripts) {
        pkgJson.scripts = spec.scripts;
      }
      if (spec.os) {
        pkgJson.os = spec.os;
      }
      if (spec.cpu) {
        pkgJson.cpu = spec.cpu;
      }
      if (spec.deprecatedLatest && version === '2.1.0') {
        pkgJson.deprecated = spec.deprecatedLatest;
      }
      const files = [
        {
          path: 'package/package.json',
          content: `${JSON.stringify(pkgJson, null, 2)}\n`,
        },
        {
          path: 'package/index.js',
          content: `'use strict';\nconst helper = require('./lib/helper');\nfunction createClient(options) {\n  const cfg = helper.normalizeOptions(options);\n  return { name: ${JSON.stringify(spec.name)}, version: ${JSON.stringify(version)}, cfg, run: (items) => helper.computeDigest(items, cfg) };\n}\nmodule.exports = { name: ${JSON.stringify(spec.name)}, version: ${JSON.stringify(version)}, createClient, helper };\n`,
        },
        {
          path: 'package/lib/helper.js',
          content: renderHelperModule(spec.name, version),
        },
        {
          path: 'package/README.md',
          content: `# ${spec.name}\n\nSynthetic offline training package ${spec.name}@${version}.\n${'payload '.repeat(64)}\n`,
        },
      ];
      if (spec.heavy && version === '2.1.0') {
        for (let fi = 0; fi < 320; fi += 1) {
          files.push({
            path: `package/dist/chunks/chunk-${String(fi).padStart(3, '0')}.js`,
            content: `// ${spec.name}@${version} chunk ${fi}\n${heavyChunk}`,
          });
        }
        // Include an ~8.5 MiB deterministic incompressible blob so the gzipped
        // tarball exceeds `MAX_HYBRID_BUFFERED_COMPRESSED_SIZE` (8 MiB) and
        // exercises the pipelined streaming extractor during PGO training.
        const blobSize = 8_900_000;
        const blob = Buffer.allocUnsafe(blobSize);
        let state = 0x9e3779b9;
        for (let offset = 0; offset < blobSize; offset += 4) {
          state ^= state << 13;
          state ^= state >>> 17;
          state ^= state << 5;
          blob.writeUInt32LE(state >>> 0, offset);
        }
        files.push({
          path: 'package/dist/native-payload.bin',
          content: blob,
        });
      }
      if (spec.hasBin) {
        const binName = `${safeName}-cli`;
        pkgJson.bin = { [binName]: 'bin/cli.js' };
        files[0].content = `${JSON.stringify(pkgJson, null, 2)}\n`;
        files.push({
          path: 'package/bin/cli.js',
          mode: 0o755,
          content: `#!/usr/bin/env node\nconsole.log(${JSON.stringify(`${spec.name}@${version}`)});\n`,
        });
      }
      const tgz = createTarGz(files);
      const sha512 = crypto.createHash('sha512').update(tgz).digest('base64');
      const sha1 = crypto.createHash('sha1').update(tgz).digest('hex');
      const tarballPath = `/tarballs/${encodeURIComponent(spec.name)}/${version}.tgz`;
      tarballs.set(tarballPath, tgz);
      versionMap[version] = {
        ...pkgJson,
        dist: {
          tarballPath,
          integrity: `sha512-${sha512}`,
          shasum: sha1,
        },
      };
      const month = String((vi % 12) + 1).padStart(2, '0');
      timeMap[version] = `2025-${month}-10T00:00:00.000Z`;
    }
    packages.set(spec.name, {
      name: spec.name,
      'dist-tags': { latest: '2.1.0', next: '2.0.0-rc.1' },
      versions: versionMap,
      time: timeMap,
    });
  }

  return { packages, tarballs };
}

function derLength(len) {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(buf.length), buf]);
}

function derSequence(items) {
  return derTag(0x30, items);
}

function derSet(items) {
  return derTag(0x31, items);
}

function derInteger(value) {
  let buf;
  if (Buffer.isBuffer(value)) {
    buf = value;
  } else {
    let hex = value.toString(16);
    if (hex.length % 2 !== 0) {
      hex = `0${hex}`;
    }
    buf = Buffer.from(hex, 'hex');
  }
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0) {
    start += 1;
  }
  buf = buf.subarray(start);
  if (buf[0] & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derBitString(bytes, unusedBits = 0) {
  return derTag(0x03, [Buffer.from([unusedBits]), bytes]);
}

function derOctetString(bytes) {
  return derTag(0x04, bytes);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map((p) => Number(p));
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i];
    const enc = [v & 0x7f];
    v >>>= 7;
    while (v > 0) {
      enc.unshift((v & 0x7f) | 0x80);
      v >>>= 7;
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(text) {
  return derTag(0x0c, Buffer.from(text, 'utf8'));
}

function derBoolean(val) {
  return derTag(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function derExplicit(tagNum, inner) {
  return derTag(0xa0 | tagNum, inner);
}

function derX509Time(date) {
  const yyyy = date.getUTCFullYear();
  const pad = (n) => String(n).padStart(2, '0');
  const tail = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  if (yyyy >= 1950 && yyyy <= 2049) {
    return derTag(0x17, Buffer.from(`${pad(yyyy % 100)}${tail}`, 'ascii'));
  }
  return derTag(0x18, Buffer.from(`${String(yyyy).padStart(4, '0')}${tail}`, 'ascii'));
}

function derNameCn(commonName) {
  return derSequence([derSet([derSequence([derOid('2.5.4.3'), derUtf8String(commonName)])])]);
}

function derExtension(oidStr, critical, valueDer) {
  const items = [derOid(oidStr)];
  if (critical) {
    items.push(derBoolean(true));
  }
  items.push(derOctetString(valueDer));
  return derSequence(items);
}

function spkiSubjectKeyId(publicKey) {
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest().subarray(0, 20);
}

function toPem(label, der) {
  const b64 = der.toString('base64');
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function signX509Cert({ serial, issuerCn, subjectCn, subjectPublicKey, issuerPrivateKey, notBefore, notAfter, extensions }) {
  const sigAlg = derSequence([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256
  const spkiDer = subjectPublicKey.export({ type: 'spki', format: 'der' });
  const tbs = derSequence([
    derExplicit(0, derInteger(2)), // v3
    derInteger(serial),
    sigAlg,
    derNameCn(issuerCn),
    derSequence([derX509Time(notBefore), derX509Time(notAfter)]),
    derNameCn(subjectCn),
    spkiDer,
    derExplicit(3, derSequence(extensions)),
  ]);
  const signature = crypto.sign('sha256', tbs, {
    key: issuerPrivateKey,
    dsaEncoding: 'der',
  });
  return derSequence([tbs, sigAlg, derBitString(signature, 0)]);
}

function generateLocalhostTlsMaterial() {
  const caKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const serverKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const now = Date.now();
  const notBefore = new Date(now - 24 * 60 * 60 * 1000);
  const notAfter = new Date(now + 10 * 365 * 24 * 60 * 60 * 1000);
  const caSki = spkiSubjectKeyId(caKeys.publicKey);
  const serverSki = spkiSubjectKeyId(serverKeys.publicKey);

  const caCertDer = signX509Cert({
    serial: 1,
    issuerCn: 'lpm-pgo-train-ca',
    subjectCn: 'lpm-pgo-train-ca',
    subjectPublicKey: caKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    notBefore,
    notAfter,
    extensions: [
      derExtension('2.5.29.19', true, derSequence([derBoolean(true)])), // BasicConstraints CA:TRUE
      derExtension('2.5.29.15', true, derBitString(Buffer.from([0x06]), 1)), // KeyUsage keyCertSign | cRLSign
      derExtension('2.5.29.14', false, derOctetString(caSki)), // SubjectKeyIdentifier
    ],
  });

  const sanValue = derSequence([
    derTag(0x82, Buffer.from('localhost', 'ascii')), // dNSName
    derTag(0x87, Buffer.from([127, 0, 0, 1])), // iPAddress 127.0.0.1
    derTag(0x87, Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])), // iPAddress ::1
  ]);
  const serverCertDer = signX509Cert({
    serial: 2,
    issuerCn: 'lpm-pgo-train-ca',
    subjectCn: 'localhost',
    subjectPublicKey: serverKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    notBefore,
    notAfter,
    extensions: [
      derExtension('2.5.29.19', true, derSequence([])), // BasicConstraints CA:FALSE
      derExtension('2.5.29.15', true, derBitString(Buffer.from([0x80]), 7)), // KeyUsage digitalSignature
      derExtension('2.5.29.37', false, derSequence([derOid('1.3.6.1.5.5.7.3.1')])), // EKU serverAuth
      derExtension('2.5.29.17', false, sanValue), // SAN
      derExtension('2.5.29.14', false, derOctetString(serverSki)), // SKI
      derExtension('2.5.29.35', false, derSequence([derTag(0x80, caSki)])), // AKI
    ],
  });

  return {
    caCertPem: toPem('CERTIFICATE', caCertDer),
    serverCertPem: toPem('CERTIFICATE', serverCertDer),
    serverKeyPem: serverKeys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function parseAcceptedEncodings(headerValue) {
  const accepted = new Set();
  for (const rawPart of String(headerValue ?? '').split(',')) {
    const [rawToken, ...params] = rawPart.split(';');
    const token = rawToken.trim().toLowerCase();
    if (!token) {
      continue;
    }
    let rejected = false;
    for (const param of params) {
      const [k, v] = param.split('=').map((s) => s.trim().toLowerCase());
      if (k === 'q' && v !== undefined) {
        const q = Number(v);
        if (!Number.isNaN(q) && q <= 0) {
          rejected = true;
        }
      }
    }
    if (!rejected) {
      accepted.add(token);
    }
  }
  return accepted;
}

function stableEncodingSlot(name) {
  const digest = crypto.createHash('sha1').update(name).digest();
  return digest.readUInt32BE(0);
}

function startRegistryServer(corpus) {
  const tls = generateLocalhostTlsMaterial();
  let baseUrl = '';
  const stats = {
    http2Requests: 0,
    http1Requests: 0,
    notModified304: 0,
    gzipMetadata: 0,
    brotliMetadata: 0,
    zstdMetadata: 0,
    largeTarballs: 0,
  };

  const handleRequest = (req, res) => {
    if (req.httpVersionMajor >= 2) {
      stats.http2Requests += 1;
    } else {
      stats.http1Requests += 1;
    }
    const reqUrl = new URL(req.url ?? '/', 'https://localhost');
    const pathname = reqUrl.pathname;
    if (pathname.startsWith('/tarballs/')) {
      const tgz = corpus.tarballs.get(pathname);
      if (!tgz) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      if (tgz.length > 8 * 1024 * 1024) {
        stats.largeTarballs += 1;
      }
      res.writeHead(200, {
        'content-type': 'application/octet-stream',
        'content-length': String(tgz.length),
      });
      res.end(tgz);
      return;
    }

    let pkgName;
    try {
      pkgName = decodeURIComponent(pathname.replace(/^\/+/, ''));
    } catch {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad request' }));
      return;
    }

    const entry = corpus.packages.get(pkgName);
    if (!entry) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
      return;
    }

    const versions = {};
    for (const [ver, meta] of Object.entries(entry.versions)) {
      versions[ver] = {
        ...meta,
        dist: {
          tarball: `${baseUrl}${meta.dist.tarballPath}`,
          integrity: meta.dist.integrity,
          shasum: meta.dist.shasum,
        },
      };
    }
    const payload = Buffer.from(
      JSON.stringify({
        name: entry.name,
        'dist-tags': entry['dist-tags'],
        versions,
        time: entry.time,
      }),
      'utf8',
    );
    const etag = `"pgo-${crypto.createHash('sha1').update(entry.name).digest('hex').slice(0, 16)}"`;
    const ifNoneMatch = String(req.headers['if-none-match'] ?? '').trim();
    if (ifNoneMatch === etag || ifNoneMatch === `W/${etag}`) {
      stats.notModified304 += 1;
      res.writeHead(304, { etag });
      res.end();
      return;
    }
    const acceptedEncodings = parseAcceptedEncodings(req.headers['accept-encoding']);
    if (payload.length >= 4096) {
      const supported = [];
      if (acceptedEncodings.has('gzip')) {
        supported.push('gzip');
      }
      if (acceptedEncodings.has('br')) {
        supported.push('br');
      }
      if (acceptedEncodings.has('zstd') && typeof zlib.zstdCompressSync === 'function') {
        supported.push('zstd');
      }
      if (supported.length > 0) {
        const chosen = supported[stableEncodingSlot(entry.name) % supported.length];
        let encoded;
        if (chosen === 'gzip') {
          stats.gzipMetadata += 1;
          encoded = zlib.gzipSync(payload, { level: 1 });
        } else if (chosen === 'br') {
          stats.brotliMetadata += 1;
          encoded = zlib.brotliCompressSync(payload, {
            params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 1 },
          });
        } else {
          stats.zstdMetadata += 1;
          encoded = zlib.zstdCompressSync(payload);
        }
        res.writeHead(200, {
          'content-type': 'application/json',
          'content-encoding': chosen,
          etag,
          'content-length': String(encoded.length),
        });
        res.end(encoded);
        return;
      }
    }
    res.writeHead(200, {
      'content-type': 'application/json',
      etag,
      'content-length': String(payload.length),
    });
    res.end(payload);
  };

  const serverOpts = {
    key: tls.serverKeyPem,
    cert: tls.serverCertPem,
    allowHTTP1: true,
  };
  const servers = [];
  const sessions = new Set();
  const sockets = new Set();

  const attachTracking = (srv) => {
    srv.on('session', (session) => {
      sessions.add(session);
      session.once('close', () => sessions.delete(session));
    });
    srv.on('connection', (socket) => {
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
    });
    servers.push(srv);
  };

  const bindAttempt = (attempt) =>
    new Promise((resolve, reject) => {
      const ipv4Server = http2.createSecureServer(serverOpts, handleRequest);
      ipv4Server.once('error', reject);
      ipv4Server.listen(0, '127.0.0.1', () => {
        const addr = ipv4Server.address();
        if (!addr || typeof addr === 'string') {
          ipv4Server.close(() =>
            reject(new Error('Failed to bind 127.0.0.1 HTTPS/HTTP2 registry server')),
          );
          return;
        }
        attachTracking(ipv4Server);
        baseUrl = `https://localhost:${addr.port}`;

        const finish = () => {
          resolve({
            baseUrl,
            caCertPem: tls.caCertPem,
            serverCertPem: tls.serverCertPem,
            stats,
            close: async () => {
              for (const session of sessions) {
                session.destroy();
              }
              for (const socket of sockets) {
                socket.destroy();
              }
              await Promise.all(
                servers.map((srv) => new Promise((done) => srv.close(() => done()))),
              );
            },
          });
        };

        // Bind a matching ::1 listener on the exact same port so `localhost`
        // never hits an unrelated process or falls back across IPv6/IPv4.
        // Only ignore errors that mean IPv6 loopback is absent; retry on
        // EADDRINUSE with a fresh port.
        const ipv6Server = http2.createSecureServer(serverOpts, handleRequest);
        ipv6Server.once('error', (err) => {
          const code = err && typeof err === 'object' ? err.code : '';
          if (code === 'EADDRNOTAVAIL' || code === 'EAFNOSUPPORT' || code === 'EACCES') {
            finish();
            return;
          }
          servers.pop();
          ipv4Server.close(() => {
            if (code === 'EADDRINUSE' && attempt < 5) {
              bindAttempt(attempt + 1).then(resolve, reject);
            } else {
              reject(err);
            }
          });
        });
        ipv6Server.listen({ host: '::1', port: addr.port, ipv6Only: true }, () => {
          attachTracking(ipv6Server);
          finish();
        });
      });
    });

  return bindAttempt(1);
}

function writeJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
}

function writeSingleProject(dir, registryUrl) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.npmrc'), `registry=${registryUrl}/\n`, 'utf8');
  const dependencies = {
    '@acme/peer-host': '^2.0.0',
    '@acme/peer-optional-host': '^2.0.0',
    '@acme/legacy-peer-bridge': '^2.0.0',
    '@acme/heavy-framework': '^2.0.0',
    '@acme/large-packument': '^2.0.0',
    '@acme/prepare-only': '^2.0.0',
    '@acme/scripted-dep': '^2.0.0',
    '@acme/deprecated-latest': '^2.0.0',
  };
  for (let i = 0; i < 6; i += 1) {
    dependencies[`@acme/peer-consumer-${i}`] = '^2.0.0';
  }
  for (let i = 0; i < 8; i += 1) {
    dependencies[`app-lib-${i}`] = '^2.0.0';
  }
  for (let i = 0; i < 6; i += 1) {
    dependencies[`@acme/pkg-${i}`] = '^2.0.0';
  }
  for (let i = 0; i < 4; i += 1) {
    dependencies[`mid-${i + 10}`] = '^2.0.0';
  }
  writeJson(path.join(dir, 'package.json'), {
    name: 'pgo-single-fixture',
    version: '1.0.0',
    private: true,
    scripts: {
      check: 'node -e "process.exit(0)"',
    },
    dependencies,
    devDependencies: {
      '@acme/pkg-6': '^2.0.0',
      '@acme/pkg-7': '^2.0.0',
      'mid-14': '^2.0.0',
    },
    optionalDependencies: {
      'leaf-17': '^1.4.0',
      '@acme/other-os-opt': '^2.0.0',
    },
  });
}

function writeWorkspaceProject(dir, registryUrl) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.npmrc'), `registry=${registryUrl}/\n`, 'utf8');
  writeJson(path.join(dir, 'package.json'), {
    name: 'pgo-workspace-fixture',
    version: '1.0.0',
    private: true,
    workspaces: ['packages/*'],
    catalogs: {
      default: {
        '@acme/peer-host': '^2.0.0',
        'mid-0': '^2.0.0',
        'leaf-0': '^1.4.0',
      },
    },
    dependencies: {
      '@acme/peer-host': 'catalog:',
    },
  });

  const members = [
    {
      dir: 'packages/core',
      name: '@ws/core',
      deps: {
        '@acme/peer-host': 'catalog:',
        '@acme/pkg-0': '^2.0.0',
        'mid-0': 'catalog:',
        'leaf-0': 'catalog:',
      },
    },
    {
      dir: 'packages/ui',
      name: '@ws/ui',
      deps: {
        '@ws/core': 'workspace:*',
        '@acme/peer-host': 'catalog:',
        'app-lib-0': '^2.0.0',
        'app-lib-1': '^2.0.0',
      },
    },
    {
      dir: 'packages/api',
      name: '@ws/api',
      deps: {
        '@ws/core': 'workspace:*',
        'app-lib-2': '^2.0.0',
        'app-lib-3': '^2.0.0',
        'mid-5': '^2.0.0',
      },
    },
    {
      dir: 'packages/web',
      name: '@ws/web',
      deps: {
        '@ws/core': 'workspace:*',
        '@ws/ui': 'workspace:*',
        '@ws/api': 'workspace:*',
        'app-lib-4': '^2.0.0',
        'app-lib-5': '^2.0.0',
      },
    },
    {
      dir: 'packages/cli',
      name: '@ws/cli',
      deps: {
        '@ws/core': 'workspace:*',
        'app-lib-6': '^2.0.0',
        'app-lib-7': '^2.0.0',
        '@acme/pkg-8': '^2.0.0',
      },
    },
    {
      dir: 'packages/tools',
      name: '@ws/tools',
      deps: {
        '@ws/core': 'workspace:*',
        '@ws/cli': 'workspace:*',
        '@acme/pkg-9': '^2.0.0',
        'mid-12': '^2.0.0',
      },
    },
  ];

  for (const m of members) {
    writeJson(path.join(dir, m.dir, 'package.json'), {
      name: m.name,
      version: '1.0.0',
      private: true,
      dependencies: m.deps,
    });
  }
}

function runLpm(lpmBin, args, cwd, env, label) {
  return new Promise((resolve, reject) => {
    const child = spawn(lpmBin, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`[${label}] timed out after 120s\nstdout:\n${stdout}\nstderr:\n${stderr}`));
    }, 120_000);
    child.once('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`[${label}] spawn failed: ${err.message}`));
    });
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      if (code !== 0) {
        reject(
          new Error(
            `[${label}] exited with code=${code} signal=${signal}\nstdout:\n${stdout}\nstderr:\n${stderr}`,
          ),
        );
        return;
      }
      resolve({ stdout, stderr });
    });
  });
}

function rmSafe(targetPath) {
  fs.rmSync(targetPath, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}

function cleanWorkspaceNodeModules(wsDir) {
  rmSafe(path.join(wsDir, 'node_modules'));
  const pkgsDir = path.join(wsDir, 'packages');
  if (fs.existsSync(pkgsDir)) {
    for (const name of fs.readdirSync(pkgsDir)) {
      rmSafe(path.join(pkgsDir, name, 'node_modules'));
    }
  }
}

async function runSelfTest() {
  const corpus = buildSyntheticCorpus();
  assert.ok(corpus.packages.size >= 50, `expected >= 50 synthetic packages, got ${corpus.packages.size}`);
  assert.ok(corpus.tarballs.size >= 800, `expected >= 800 tarballs, got ${corpus.tarballs.size}`);

  const envNoProf = buildTrainingEnv({
    hostEnv: {
      PATH: '/usr/bin',
      CI: 'true',
      GITHUB_ACTIONS: 'true',
      ACTIONS_ID_TOKEN_REQUEST_URL: 'https://example.invalid',
      HTTPS_PROXY: 'http://127.0.0.1:9',
      LPM_TOKEN: 'secret',
      LPM_STORE_VERSION: '1',
      LPM_LINKER: 'legacy',
      npm_config_registry: 'https://registry.npmjs.org/',
    },
    fakeHome: '/tmp/fake-home',
    lpmHome: '/tmp/fake-home/.lpm',
    profrawDir: null,
    platform: 'linux',
  });
  assert.equal(envNoProf.PATH, '/usr/bin');
  assert.equal(envNoProf.LPM_NO_UPDATE_CHECK, '1');
  assert.equal(envNoProf.LPM_NPM_FIREWALL, 'off');
  assert.equal(envNoProf.LPM_SOCKET_FIREWALL, 'false');
  assert.equal(envNoProf.LPM_FORCE_FILE_AUTH, '1');
  assert.equal(envNoProf.LPM_FORCE_FILE_VAULT, '1');
  assert.equal(envNoProf.LPM_DISABLE_HOST_CLI_AUTH, '1');
  assert.equal(envNoProf.LPM_SIGSTORE_TUF_URL_OVERRIDE, 'off');
  assert.equal(envNoProf.LPM_DISABLE_TELEMETRY, '1');
  assert.equal(envNoProf.LLVM_PROFILE_FILE, undefined);
  for (const forbidden of [
    'CI',
    'GITHUB_ACTIONS',
    'ACTIONS_ID_TOKEN_REQUEST_URL',
    'HTTPS_PROXY',
    'LPM_TOKEN',
    'LPM_STORE_VERSION',
    'LPM_LINKER',
    'npm_config_registry',
  ]) {
    assert.equal(envNoProf[forbidden], undefined, `${forbidden} must not leak into training env`);
  }

  const envWithProf = buildTrainingEnv({
    hostEnv: { Path: 'C:\\Windows\\System32', SystemRoot: 'C:\\Windows', LPM_TOKEN: 'secret' },
    fakeHome: 'C:\\tmp\\home',
    lpmHome: 'C:\\tmp\\home\\.lpm',
    profrawDir: 'C:\\tmp\\profraw',
    platform: 'win32',
  });
  assert.equal(envWithProf.Path, 'C:\\Windows\\System32');
  assert.equal(envWithProf.SystemRoot, 'C:\\Windows');
  assert.equal(envWithProf.LPM_TOKEN, undefined);
  assert.ok(envWithProf.LLVM_PROFILE_FILE.endsWith('lpm-%p-%m.profraw'));

  const samplePkg = corpus.packages.get('@acme/pkg-3');
  assert.ok(samplePkg, 'scoped package should exist');
  const meta = samplePkg.versions['2.1.0'];
  assert.ok(meta.dist.integrity.startsWith('sha512-'));
  const rawTgz = corpus.tarballs.get(meta.dist.tarballPath);
  const decompressed = zlib.gunzipSync(rawTgz);
  assert.equal(decompressed.length % 512, 0);
  const archiveText = decompressed.toString('utf8');
  assert.ok(archiveText.includes('package/package.json'));
  assert.ok(archiveText.includes('DependencyGraphCache'));

  const server = await startRegistryServer(corpus);
  try {
    const caCert = new crypto.X509Certificate(server.caCertPem);
    const serverCert = new crypto.X509Certificate(server.serverCertPem);
    assert.equal(caCert.ca, true, 'CA cert must have CA:TRUE');
    assert.equal(serverCert.ca, false, 'server cert must be an end-entity cert');
    assert.equal(serverCert.checkIssued(caCert), true, 'server cert must be issued by CA');
    assert.equal(serverCert.verify(caCert.publicKey), true, 'server cert signature must verify');
    assert.equal(serverCert.checkHost('localhost'), 'localhost', 'server cert must match localhost');
    assert.equal(serverCert.checkIP('127.0.0.1'), '127.0.0.1', 'server cert must match 127.0.0.1');
    assert.equal(serverCert.checkIP('::1'), '::1', 'server cert must match ::1');
    const parsedEnc = parseAcceptedEncodings('gzip;q=0, br;q=0.8, deflate, zstd;q=1');
    assert.equal(parsedEnc.has('gzip'), false, 'q=0 encoding must be rejected');
    assert.equal(parsedEnc.has('br'), true, 'br with positive q must be accepted');
    assert.equal(parsedEnc.has('zstd'), true, 'zstd must be accepted');

    const h2Client = http2.connect(server.baseUrl, { ca: server.caCertPem });
    try {
      const h2Request = (reqPath, headers = {}) =>
        new Promise((resolve, reject) => {
          const stream = h2Client.request({ ':path': reqPath, ...headers });
          let status = 0;
          let respHeaders = {};
          const chunks = [];
          stream.on('response', (hdrs) => {
            status = Number(hdrs[':status']);
            respHeaders = hdrs;
          });
          stream.on('data', (chunk) => chunks.push(chunk));
          stream.on('end', () => resolve({ status, headers: respHeaders, body: Buffer.concat(chunks) }));
          stream.on('error', reject);
          stream.end();
        });

      const metaRes = await h2Request('/@acme%2Fpkg-3', { 'accept-encoding': 'gzip, br' });
      assert.equal(metaRes.status, 200);
      const decodedMeta =
        metaRes.headers['content-encoding'] === 'gzip'
          ? zlib.gunzipSync(metaRes.body)
          : metaRes.headers['content-encoding'] === 'br'
            ? zlib.brotliDecompressSync(metaRes.body)
            : metaRes.body;
      const body = JSON.parse(decodedMeta.toString('utf8'));
      const tgzUrl = new URL(body.versions['2.1.0'].dist.tarball);
      assert.ok(tgzUrl.href.startsWith(server.baseUrl));

      const tgzRes = await h2Request(tgzUrl.pathname);
      assert.equal(tgzRes.status, 200);
      const digest = `sha512-${crypto.createHash('sha512').update(tgzRes.body).digest('base64')}`;
      assert.equal(digest, body.versions['2.1.0'].dist.integrity);

      const badRes = await h2Request('/%E0%A4%A');
      assert.equal(badRes.status, 400);
      assert.ok(server.stats.http2Requests >= 3, 'self-test must exercise HTTP/2');
    } finally {
      h2Client.close();
    }

    // Also verify HTTP/1.1 fallback over TLS.
    const h1Status = await new Promise((resolve, reject) => {
      const req = https.get(
        `${server.baseUrl}/leaf-0`,
        { ca: server.caCertPem, ALPNProtocols: ['http/1.1'] },
        (res) => {
          res.resume();
          res.once('end', () => resolve(res.statusCode));
        },
      );
      req.once('error', reject);
    });
    assert.equal(h1Status, 200);
  } finally {
    await server.close();
  }
  console.log(`pgo-train self-test passed (${corpus.packages.size} packages, ${corpus.tarballs.size} tarballs, HTTPS+HTTP/2)`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.selfTest) {
    await runSelfTest();
    return;
  }
  if (!opts.lpmBin) {
    throw new Error('--lpm-bin is required (or pass --self-test)');
  }
  if (!fs.existsSync(opts.lpmBin)) {
    throw new Error(`--lpm-bin does not exist: ${opts.lpmBin}`);
  }
  if (opts.profrawDir) {
    fs.mkdirSync(opts.profrawDir, { recursive: true });
  }

  const log = (msg) => {
    if (!opts.quiet) {
      console.log(`[pgo-train] ${msg}`);
    }
  };

  const workDir = opts.workDir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-pgo-train-'));
  fs.mkdirSync(workDir, { recursive: true });
  const fakeHome = path.join(workDir, 'home');
  const lpmHome = path.join(fakeHome, '.lpm');
  const singleDir = path.join(workDir, 'single');
  const wsDir = path.join(workDir, 'workspace');
  fs.mkdirSync(lpmHome, { recursive: true });
  fs.mkdirSync(path.join(fakeHome, 'tmp'), { recursive: true });
  if (process.platform === 'win32') {
    fs.mkdirSync(path.join(fakeHome, 'AppData', 'Roaming'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, 'AppData', 'Local'), { recursive: true });
  }

  const corpus = buildSyntheticCorpus();
  const server = await startRegistryServer(corpus);
  try {
    const caPath = path.join(fakeHome, 'pgo-ca.pem');
    fs.writeFileSync(caPath, server.caCertPem, 'utf8');
    // Put cafile in the isolated fake user .npmrc so both single and workspace
    // fixtures trust the local HTTPS/HTTP2 training CA without project-layer warnings.
    fs.writeFileSync(path.join(fakeHome, '.npmrc'), `cafile=${caPath.replace(/\\/g, '/')}\n`, 'utf8');
    writeSingleProject(singleDir, server.baseUrl);
    writeWorkspaceProject(wsDir, server.baseUrl);

    const env = buildTrainingEnv({
      hostEnv: process.env,
      fakeHome,
      lpmHome,
      profrawDir: opts.profrawDir,
    });

    const installFlags = ['install', '--policy=deny', '--no-security-summary', '--no-skills'];
    const t0 = Date.now();

    log('startup (--version, -h, --help)');
    for (let i = 0; i < 3; i += 1) {
      await runLpm(opts.lpmBin, ['--version'], workDir, env, `version-${i + 1}`);
      await runLpm(opts.lpmBin, ['-h'], workDir, env, `help-short-${i + 1}`);
      await runLpm(opts.lpmBin, ['--help'], workDir, env, `help-${i + 1}`);
    }

    log('single-package: cold install');
    await runLpm(opts.lpmBin, installFlags, singleDir, env, 'single-cold');
    assert.ok(fs.existsSync(path.join(singleDir, 'node_modules', '@acme', 'peer-host', 'package.json')));
    assert.ok(fs.existsSync(path.join(singleDir, 'lpm.lock')));
    // On non-root Linux with same-device non-CoW filesystems (where objects are
    // extracted 0444), independently probe reflink support and assert that
    // project-local `.lpm/` actually hardlinks immutable CAS files so PGO
    // profiles the production linkat(2) fast path.
    if (process.platform === 'linux') {
      const uid = typeof process.getuid === 'function' ? process.getuid() : 0;
      if (uid === 0) {
        log('linux hardlink check: skipped (running as uid=0)');
      } else {
        const storeDev = fs.statSync(lpmHome).dev;
        const projDev = fs.statSync(singleDir).dev;
        const probeSrc = path.join(workDir, '.pgo-reflink-probe-src');
        const probeDst = path.join(workDir, '.pgo-reflink-probe-dst');
        let supportsReflink = false;
        try {
          fs.writeFileSync(probeSrc, 'probe');
          try {
            fs.copyFileSync(probeSrc, probeDst, fs.constants.COPYFILE_FICLONE_FORCE);
            supportsReflink = true;
          } catch {
            supportsReflink = false;
          }
        } finally {
          rmSafe(probeSrc);
          rmSafe(probeDst);
        }
        const linkPkgJson = fs.realpathSync(path.join(singleDir, 'node_modules', '@acme', 'prepare-only', 'package.json'));
        const linkStat = fs.lstatSync(linkPkgJson);
        const readonlyMode = (linkStat.mode & 0o222) === 0;
        if (storeDev !== projDev) {
          log(`linux hardlink check: skipped (cross-device store=${storeDev} proj=${projDev})`);
        } else if (supportsReflink) {
          log(`linux hardlink check: skipped (filesystem supports FICLONE) mode=0${(linkStat.mode & 0o777).toString(8)} nlink=${linkStat.nlink}`);
        } else {
          assert.ok(
            readonlyMode && linkStat.nlink >= 2,
            `expected hardlinked readonly package.json (mode&0222==0 && nlink >= 2) at ${linkPkgJson}, got mode=0${(linkStat.mode & 0o777).toString(8)} nlink=${linkStat.nlink}`,
          );
          log(`linux hardlink check: hardlinks_verified=true mode=0${(linkStat.mode & 0o777).toString(8)} nlink=${linkStat.nlink}`);
        }
      }
    }

    log('single-package: fresh-warm x3');
    for (let i = 0; i < 3; i += 1) {
      rmSafe(path.join(singleDir, 'node_modules'));
      rmSafe(path.join(singleDir, 'lpm.lock'));
      rmSafe(path.join(singleDir, 'lpm.lockb'));
      await runLpm(opts.lpmBin, installFlags, singleDir, env, `single-fresh-warm-${i + 1}`);
    }

    log('single-package: expired-metadata 304 revalidation');
    {
      const metaCacheDir = path.join(lpmHome, 'cache', 'metadata');
      if (fs.existsSync(metaCacheDir)) {
        const oldTime = new Date(Date.now() - 86_400_000);
        const touchOld = (dir) => {
          for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) {
              touchOld(full);
            } else if (entry.isFile()) {
              fs.utimesSync(full, oldTime, oldTime);
            }
          }
        };
        touchOld(metaCacheDir);
      }
      rmSafe(path.join(singleDir, 'node_modules'));
      rmSafe(path.join(singleDir, 'lpm.lock'));
      rmSafe(path.join(singleDir, 'lpm.lockb'));
      await runLpm(opts.lpmBin, installFlags, singleDir, env, 'single-expired-304');
    }

    log('single-package: ci-warm (--frozen-lockfile) x5 + lpm ci + --force');
    for (let i = 0; i < 5; i += 1) {
      rmSafe(path.join(singleDir, 'node_modules'));
      const args = i === 0 ? ['--json', ...installFlags, '--frozen-lockfile'] : [...installFlags, '--frozen-lockfile'];
      await runLpm(opts.lpmBin, args, singleDir, env, `single-ci-warm-${i + 1}`);
    }
    await runLpm(
      opts.lpmBin,
      ['ci', '--policy=deny', '--no-security-summary', '--no-skills'],
      singleDir,
      env,
      'single-ci-cmd',
    );
    await runLpm(opts.lpmBin, [...installFlags, '--force'], singleDir, env, 'single-force');

    log('single-package: ci-cold (--frozen-lockfile)');
    rmSafe(path.join(singleDir, 'node_modules'));
    rmSafe(path.join(lpmHome, 'store'));
    rmSafe(path.join(lpmHome, 'cache'));
    await runLpm(opts.lpmBin, [...installFlags, '--frozen-lockfile'], singleDir, env, 'single-ci-cold');

    log('single-package: up-to-date x5 + post-.cache noop + why + graph + dedupe + outdated + run + incremental add');
    for (let i = 0; i < 5; i += 1) {
      await runLpm(opts.lpmBin, installFlags, singleDir, env, `single-up-to-date-${i + 1}`);
    }
    // Simulate bundler writing `node_modules/.cache/vite/dep.js` and verify
    // the post-.cache noop fast-path restamp is trained.
    fs.mkdirSync(path.join(singleDir, 'node_modules', '.cache', 'vite'), { recursive: true });
    fs.writeFileSync(path.join(singleDir, 'node_modules', '.cache', 'vite', 'dep.js'), 'export {};\n', 'utf8');
    await runLpm(opts.lpmBin, installFlags, singleDir, env, 'single-post-cache-noop-1');
    await runLpm(opts.lpmBin, installFlags, singleDir, env, 'single-post-cache-noop-2');
    for (let i = 0; i < 2; i += 1) {
      await runLpm(opts.lpmBin, ['--json', 'why', '@acme/peer-host'], singleDir, env, `single-why-${i + 1}`);
      await runLpm(opts.lpmBin, ['graph'], singleDir, env, `single-graph-${i + 1}`);
      await runLpm(opts.lpmBin, ['dedupe', '--check'], singleDir, env, `single-dedupe-check-${i + 1}`);
      await runLpm(opts.lpmBin, ['outdated', '--prefer-offline'], singleDir, env, `single-outdated-${i + 1}`);
    }
    for (let i = 0; i < 3; i += 1) {
      await runLpm(opts.lpmBin, ['run', 'check'], singleDir, env, `single-run-${i + 1}`);
    }
    await runLpm(
      opts.lpmBin,
      ['install', 'leaf-15@1.4.0', '--policy=deny', '--no-security-summary', '--no-skills'],
      singleDir,
      env,
      'single-incremental-add-1',
    );
    await runLpm(
      opts.lpmBin,
      ['install', 'leaf-16@1.4.0', '--policy=deny', '--no-security-summary', '--no-skills'],
      singleDir,
      env,
      'single-incremental-add-2',
    );

    log('workspace monorepo: cold install');
    await runLpm(opts.lpmBin, installFlags, wsDir, env, 'ws-cold');
    assert.ok(fs.existsSync(path.join(wsDir, 'lpm.lock')));

    log('workspace monorepo: fresh-warm x2');
    for (let i = 0; i < 2; i += 1) {
      cleanWorkspaceNodeModules(wsDir);
      rmSafe(path.join(wsDir, 'lpm.lock'));
      rmSafe(path.join(wsDir, 'lpm.lockb'));
      await runLpm(opts.lpmBin, installFlags, wsDir, env, `ws-fresh-warm-${i + 1}`);
    }

    log('workspace monorepo: ci-warm (--frozen-lockfile) x4');
    for (let i = 0; i < 4; i += 1) {
      cleanWorkspaceNodeModules(wsDir);
      const args = i === 0 ? ['--json', ...installFlags, '--frozen-lockfile'] : [...installFlags, '--frozen-lockfile'];
      await runLpm(opts.lpmBin, args, wsDir, env, `ws-ci-warm-${i + 1}`);
    }

    log('workspace monorepo: ci-cold (--frozen-lockfile)');
    cleanWorkspaceNodeModules(wsDir);
    rmSafe(path.join(lpmHome, 'store'));
    rmSafe(path.join(lpmHome, 'cache'));
    await runLpm(opts.lpmBin, [...installFlags, '--frozen-lockfile'], wsDir, env, 'ws-ci-cold');

    log('workspace monorepo: up-to-date x3');
    for (let i = 0; i < 3; i += 1) {
      await runLpm(opts.lpmBin, installFlags, wsDir, env, `ws-up-to-date-${i + 1}`);
    }

    assert.ok(
      server.stats.http2Requests > 0,
      `expected HTTPS/HTTP2 requests > 0, got ${server.stats.http2Requests}`,
    );
    assert.ok(
      server.stats.notModified304 > 0,
      `expected 304 conditional metadata revalidation hits > 0, got ${server.stats.notModified304}`,
    );
    assert.ok(
      server.stats.gzipMetadata > 0,
      `expected gzip metadata responses > 0, got ${server.stats.gzipMetadata}`,
    );
    assert.ok(
      server.stats.largeTarballs > 0,
      `expected >8 MiB tarball responses > 0, got ${server.stats.largeTarballs}`,
    );
    log(
      `verified PGO paths: h2=${server.stats.http2Requests} h1=${server.stats.http1Requests} 304=${server.stats.notModified304} gzip=${server.stats.gzipMetadata} br=${server.stats.brotliMetadata} zstd=${server.stats.zstdMetadata} large_tgz=${server.stats.largeTarballs}`,
    );

    if (opts.profrawDir) {
      const files = fs.readdirSync(opts.profrawDir).filter((f) => f.endsWith('.profraw'));
      if (files.length === 0) {
        throw new Error(`No .profraw files written to ${opts.profrawDir}`);
      }
      log(`collected ${files.length} .profraw file(s) in ${opts.profrawDir}`);
    }

    const secs = ((Date.now() - t0) / 1000).toFixed(2);
    log(`completed offline training workload in ${secs}s`);
  } finally {
    await server.close();
    if (!opts.keepWork) {
      if (!opts.workDir) {
        rmSafe(workDir);
      } else {
        rmSafe(singleDir);
        rmSafe(wsDir);
        rmSafe(fakeHome);
      }
    }
  }
}

main().catch((err) => {
  console.error(`[pgo-train] ERROR: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
