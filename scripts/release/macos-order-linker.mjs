#!/usr/bin/env node

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const DELAY_LOAD_CHECK = fileURLToPath(new URL('check-macos-delay-load.mjs', import.meta.url));
// Opening these runs about 380 initializers, which commands that use no
// Keychain, TLS trust, file events or Touch ID can skip.
const DELAYED_FRAMEWORKS = ['CoreFoundation', 'Security', 'CoreServices', 'LocalAuthentication'];

function parseResponseFile(text) {
  const tokens = [];
  let current = '';
  let inToken = false;
  let quote = null;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === '"' || next === '\\') {
          current += next;
          i += 1;
          continue;
        }
      }
      if (ch === '"') {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (/\s/.test(ch)) {
      if (inToken) {
        tokens.push(current);
        current = '';
        inToken = false;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < text.length) {
      current += text[i + 1];
      i += 1;
      inToken = true;
      continue;
    }
    current += ch;
    inToken = true;
  }

  if (inToken) {
    tokens.push(current);
  }
  return tokens;
}

function expandArgs(argv, seen = new Set()) {
  const expanded = [];
  for (const arg of argv) {
    if (arg.startsWith('@') && arg.length > 1) {
      const filePath = path.resolve(arg.slice(1));
      if (!seen.has(filePath) && fs.existsSync(filePath)) {
        seen.add(filePath);
        const text = fs.readFileSync(filePath, 'utf8');
        const nested = expandArgs(parseResponseFile(text), seen);
        expanded.push(...nested);
        continue;
      }
    }
    expanded.push(arg);
  }
  return expanded;
}

function findOutputPath(expanded) {
  let outPath = null;
  for (let i = 0; i < expanded.length; i += 1) {
    const arg = expanded[i];
    if (arg === '-o' && i + 1 < expanded.length) {
      outPath = expanded[i + 1];
      i += 1;
    } else if (arg.startsWith('-o') && arg.length > 2) {
      outPath = arg.slice(2);
    }
  }
  return outPath;
}

function isTargetBinaryPath(outPath) {
  if (!outPath) {
    return false;
  }
  const outBase = path.basename(outPath);
  return outBase === 'lpm-rs' || outBase.startsWith('lpm_rs-');
}

function stripLlvmSuffix(sym) {
  return sym.replace(/\.llvm\.\d+$/, '');
}

function normalizeRawSymbol(raw) {
  // LLVM temporal profiles can emit `<source_file>:<symbol>` for internal-linkage
  // C functions; strip the file prefix only when not part of `::`.
  const colonIdx = raw.lastIndexOf(':');
  if (colonIdx > 0 && !raw.includes('::')) {
    return raw.slice(colonIdx + 1);
  }
  return raw;
}

function remapOrderSymbols(rawLines, objectSymbols) {
  const exactSet = new Set();
  const byBase = new Map();
  for (const line of objectSymbols) {
    const sym = line.trim();
    if (!sym || sym.endsWith(':') || sym.startsWith('ltmp') || sym.startsWith('L')) {
      continue;
    }
    exactSet.add(sym);
    const base = stripLlvmSuffix(sym);
    let list = byBase.get(base);
    if (!list) {
      list = [];
      byBase.set(base, list);
    }
    list.push(sym);
  }

  const emitted = new Set();
  const ordered = [];
  const emit = (sym) => {
    if (!emitted.has(sym)) {
      emitted.add(sym);
      ordered.push(sym);
    }
  };

  for (const rawLine of rawLines) {
    const raw = rawLine.trim();
    if (!raw || raw.startsWith('#')) {
      continue;
    }
    const candidates = [raw];
    const strippedFile = normalizeRawSymbol(raw);
    if (strippedFile !== raw) {
      candidates.push(strippedFile);
    }
    for (const candidate of candidates) {
      const machoSym = `_${candidate}`;
      if (exactSet.has(machoSym)) {
        emit(machoSym);
        break;
      }
      const matches = byBase.get(stripLlvmSuffix(machoSym));
      if (matches) {
        for (const match of matches) {
          emit(match);
        }
        break;
      }
    }
  }
  return ordered;
}

function invokeLinker(realLinker, args) {
  const res = spawnSync(realLinker, args, { stdio: 'inherit' });
  if (res.error) {
    console.error(`[macos-order-linker] failed to invoke ${realLinker}: ${res.error.message}`);
    return 1;
  }
  if (res.signal) {
    console.error(`[macos-order-linker] ${realLinker} terminated by signal ${res.signal}`);
    return 1;
  }
  return res.status ?? 1;
}

// Links with the frameworks delayed where that is known to be safe, and
// normally otherwise. Only Apple silicon qualifies: on Intel, each load of a
// delayed value changes the condition flags.
function linkTarget(realLinker, args, expanded, outPath) {
  const architecture = expanded.indexOf('-arch');
  if (architecture === -1 || expanded[architecture + 1] !== 'arm64') {
    return invokeLinker(realLinker, args);
  }
  const delayed = DELAYED_FRAMEWORKS.map((name) => `-Wl,-delay_framework,${name}`);
  if (
    invokeLinker(realLinker, [...args, ...delayed]) === 0 &&
    // rustc strips the names this reads as soon as the linker returns.
    invokeLinker(process.execPath, [DELAY_LOAD_CHECK, outPath]) === 0
  ) {
    return 0;
  }
  console.error('[macos-order-linker] linking again, with every framework loaded at start-up');
  // Were this link to fail too, the refused program must not stay behind.
  fs.rmSync(outPath, { force: true });
  return invokeLinker(realLinker, args);
}

function parseMinMatched() {
  const raw = process.env.LPM_ORDER_MIN_MATCHED;
  if (!raw) {
    return 1;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 1) {
    throw new Error(`Invalid LPM_ORDER_MIN_MATCHED value: ${raw}`);
  }
  return parsed;
}

function run(argv) {
  if (argv.length === 1 && argv[0] === '--self-test') {
    runSelfTest();
    return 0;
  }

  const realLinker = process.env.LPM_REAL_LINKER || 'cc';
  const rawOrderFile = process.env.LPM_MACOS_RAW_ORDER_FILE;

  if (!rawOrderFile) {
    return invokeLinker(realLinker, argv);
  }
  if (!fs.existsSync(rawOrderFile)) {
    console.error(`[macos-order-linker] LPM_MACOS_RAW_ORDER_FILE does not exist: ${rawOrderFile}`);
    return 1;
  }

  const expanded = expandArgs(argv);
  const outPath = findOutputPath(expanded);
  if (!isTargetBinaryPath(outPath)) {
    return invokeLinker(realLinker, argv);
  }

  const objFiles = expanded.filter((a) => a.endsWith('.o') && fs.existsSync(a));
  if (objFiles.length === 0) {
    return invokeLinker(realLinker, argv);
  }

  const nmBin = process.env.LPM_NM_BIN || 'nm';
  const objectSymbols = [];
  for (let i = 0; i < objFiles.length; i += 64) {
    const batch = objFiles.slice(i, i + 64);
    const nmRes = spawnSync(nmBin, ['-j', '--defined-only', ...batch], {
      encoding: 'utf8',
      maxBuffer: 256 * 1024 * 1024,
    });
    if (nmRes.error) {
      console.error(`[macos-order-linker] failed to invoke ${nmBin}: ${nmRes.error.message}`);
      return 1;
    }
    if (nmRes.signal) {
      console.error(`[macos-order-linker] ${nmBin} terminated by signal ${nmRes.signal}`);
      return 1;
    }
    if (nmRes.status !== 0) {
      console.error(`[macos-order-linker] ${nmBin} failed: ${nmRes.stderr}`);
      return nmRes.status ?? 1;
    }
    for (const line of nmRes.stdout.split('\n')) {
      if (line.length > 0) {
        objectSymbols.push(line);
      }
    }
  }

  const minMatched = parseMinMatched();
  const rawLines = fs.readFileSync(rawOrderFile, 'utf8').split('\n');
  const ordered = remapOrderSymbols(rawLines, objectSymbols);
  if (ordered.length < minMatched) {
    console.error(
      `[macos-order-linker] matched only ${ordered.length} temporal symbol(s) (minimum required: ${minMatched}); check Pass 1/Pass 2 Cargo metadata parity`,
    );
    return 1;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-order-'));
  try {
    const remappedOrderPath = path.join(tmpDir, 'lpm-remapped.order');
    fs.writeFileSync(remappedOrderPath, `${ordered.join('\n')}\n`, 'utf8');
    console.error(
      `[macos-order-linker] matched ${ordered.length} temporal symbols across ${objFiles.length} object(s)`,
    );
    // Use -Xlinker pairs instead of -Wl,-order_file,<path> so paths containing
    // commas (such as runner TMPDIR values) are never split by clang/gcc.
    const linkArgs = [...argv, '-Xlinker', '-order_file', '-Xlinker', remappedOrderPath];
    if (process.env.LPM_ORDER_FILE_STATS === '1') {
      linkArgs.push('-Xlinker', '-order_file_statistics');
    }
    return linkTarget(realLinker, linkArgs, expanded, outPath);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function runSelfTest() {
  assert.equal(isTargetBinaryPath('/tmp/target/release/deps/lpm_rs-406833bc'), true);
  assert.equal(isTargetBinaryPath('/tmp/target/release/lpm-rs'), true);
  assert.equal(isTargetBinaryPath('/tmp/target/release/build/foo/build-script-build'), false);

  assert.equal(findOutputPath(['-o', '/tmp/first', '-o', '/tmp/lpm-rs']), '/tmp/lpm-rs');
  assert.equal(findOutputPath(['-o/tmp/lpm-rs', 'a.o']), '/tmp/lpm-rs');

  assert.deepEqual(
    parseResponseFile(`"-o" "dir with \\"quotes\\"\\\\path" 'single quoted' plain\\ space`),
    ['-o', 'dir with "quotes"\\path', 'single quoted', 'plain space'],
  );

  const remapped = remapOrderSymbols(
    [
      '# Ordered 4 functions',
      'main',
      '_RNvCs3yRFvgn6Xl9_10lpm_common11termination7install',
      'sqlite3.c:sqlite3VdbeExec',
      'internal_helper.llvm.12345',
      '_RNvCsDIFFERENT00_10lpm_common11termination7install',
    ],
    [
      'lpm_rs.rcgu.o:',
      'ltmp0',
      'L_anon.1',
      '_main',
      '__RNvCs3yRFvgn6Xl9_10lpm_common11termination7install',
      '_sqlite3VdbeExec',
      '_internal_helper.llvm.99999',
    ],
  );
  assert.deepEqual(remapped, [
    '_main',
    '__RNvCs3yRFvgn6Xl9_10lpm_common11termination7install',
    '_sqlite3VdbeExec',
    '_internal_helper.llvm.99999',
  ]);

  const selfScript = path.resolve(process.argv[1]);
  const rootTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-order-selftest-'));
  try {
    const commaTmp = path.join(rootTmp, 'tmp,with,comma');
    fs.mkdirSync(commaTmp, { recursive: true });

    const objPath = path.join(rootTmp, 'unit.o');
    fs.writeFileSync(objPath, '');
    const innerRsp = path.join(rootTmp, 'inner.rsp');
    const outerRsp = path.join(rootTmp, 'outer.rsp');
    fs.writeFileSync(innerRsp, `"${objPath}"\n`);
    fs.writeFileSync(outerRsp, `-o "${path.join(rootTmp, 'lpm-rs')}" "@${innerRsp}"\n`);
    const expanded = expandArgs([`@${outerRsp}`]);
    assert.equal(findOutputPath(expanded), path.join(rootTmp, 'lpm-rs'));
    assert.ok(expanded.includes(objPath));

    const fakeNm = path.join(rootTmp, 'fake-nm.sh');
    fs.writeFileSync(
      fakeNm,
      '#!/usr/bin/env bash\nprintf "_main\\n__RNvCs3yRFvgn6Xl9_6lpm_rs4main\\n"\n',
      { mode: 0o755 },
    );

    const capturedPath = path.join(rootTmp, 'captured.json');
    const fakeLinker = path.join(rootTmp, 'fake-linker.sh');
    fs.writeFileSync(
      fakeLinker,
      `#!/usr/bin/env bash
set -euo pipefail
node -e '
  const fs = require("node:fs");
  const args = process.argv.slice(1);
  const idx = args.indexOf("-order_file");
  const orderPath = idx >= 0 ? args[idx + 2] : null;
  const contents = orderPath && fs.existsSync(orderPath) ? fs.readFileSync(orderPath, "utf8") : null;
  fs.writeFileSync(${JSON.stringify(capturedPath)}, JSON.stringify({ args, orderPath, contents }));
' -- "$@"
exit "\${FAKE_LINKER_EXIT:-0}"
`,
      { mode: 0o755 },
    );

    const rawOrder = path.join(rootTmp, 'raw.order');
    fs.writeFileSync(rawOrder, 'main\n_RNvCs3yRFvgn6Xl9_6lpm_rs4main\n');

    const happyRes = spawnSync(process.execPath, [selfScript, `@${outerRsp}`], {
      env: {
        ...process.env,
        TMPDIR: commaTmp,
        LPM_REAL_LINKER: fakeLinker,
        LPM_NM_BIN: fakeNm,
        LPM_MACOS_RAW_ORDER_FILE: rawOrder,
      },
      encoding: 'utf8',
    });
    assert.equal(happyRes.status, 0, happyRes.stderr);
    const captured = JSON.parse(fs.readFileSync(capturedPath, 'utf8'));
    const orderIdx = captured.args.indexOf('-order_file');
    assert.ok(orderIdx > 0 && captured.args[orderIdx - 1] === '-Xlinker');
    assert.equal(captured.args[orderIdx + 1], '-Xlinker');
    assert.ok(captured.orderPath.includes('tmp,with,comma'));
    assert.equal(captured.contents, '_main\n__RNvCs3yRFvgn6Xl9_6lpm_rs4main\n');
    assert.deepEqual(
      fs.readdirSync(commaTmp).filter((name) => name.startsWith('lpm-order-')),
      [],
      'temporary order-file directory must be cleaned up on success',
    );

    const failLinkRes = spawnSync(process.execPath, [selfScript, `@${outerRsp}`], {
      env: {
        ...process.env,
        TMPDIR: commaTmp,
        LPM_REAL_LINKER: fakeLinker,
        LPM_NM_BIN: fakeNm,
        LPM_MACOS_RAW_ORDER_FILE: rawOrder,
        FAKE_LINKER_EXIT: '42',
      },
      encoding: 'utf8',
    });
    assert.equal(failLinkRes.status, 42);
    assert.deepEqual(
      fs.readdirSync(commaTmp).filter((name) => name.startsWith('lpm-order-')),
      [],
      'temporary order-file directory must be cleaned up when linker fails',
    );

    const fakeOtool = path.join(rootTmp, 'fake-otool.sh');
    fs.writeFileSync(
      fakeOtool,
      `#!/usr/bin/env bash
case "$1" in
  -s) printf '_dlopenHelper$Security:\\n'
      for pair in "x1, x0" "x3, x2" "x5, x4" "x7, x6" "x9, x8" "x11, x10" "x13, x12" "x15, x14" "x17, x16" "q1, q0" "q3, q2" "q5, q4" "q7, q6" "x29, x30"; do
        printf '0000000100000000\\ta9bf7bfd\\tstp\\t%s, [sp]\\n' "$pair"
      done
      printf '0000000100000004\\t94000000\\tbl\\t0x100000860\\n' ;;
  -tvVj) printf '%b' "$FAKE_DISASSEMBLY" ;;
esac
`,
      { mode: 0o755 },
    );
    const links = path.join(rootTmp, 'links');
    const countingLinker = path.join(rootTmp, 'counting-linker.sh');
    fs.writeFileSync(
      countingLinker,
      `#!/usr/bin/env bash
case "$*" in
  *-delay_framework*) echo delayed >> ${links}; exit "\${FAKE_DELAYED_EXIT:-0}" ;;
  *) echo normal >> ${links}; exit "\${FAKE_LINKER_EXIT:-0}" ;;
esac
`,
      { mode: 0o755 },
    );
    const linkFor = (arch, env) => {
      fs.rmSync(links, { force: true });
      const { status, stderr } = spawnSync(process.execPath, [selfScript, `@${outerRsp}`, '-arch', arch], {
        env: {
          ...process.env,
          LPM_REAL_LINKER: countingLinker,
          LPM_NM_BIN: fakeNm,
          LPM_OTOOL_BIN: fakeOtool,
          LPM_MACOS_RAW_ORDER_FILE: rawOrder,
          ...env,
        },
        encoding: 'utf8',
      });
      return { status, stderr, links: fs.readFileSync(links, 'utf8').trim().split('\n') };
    };
    const load = '0000000100000004\\t94000000\\tbl\\t_kSecClass$loadHelper_x8\\n';
    const safe = `_f:\\n0000000100000000\\ta9bf7bfd\\tstp\\tx29, x30, [sp, #-0x10]!\\n${load}`;
    const delayed = linkFor('arm64', { FAKE_DISASSEMBLY: safe });
    assert.deepEqual([delayed.status, delayed.links], [0, ['delayed']], delayed.stderr);
    const refused = linkFor('arm64', { FAKE_DISASSEMBLY: `_f:\\n${load}` });
    assert.deepEqual([refused.status, refused.links], [0, ['delayed', 'normal']], refused.stderr);
    assert.match(refused.stderr, /_f: its return address may not be saved/);
    const oldLinker = linkFor('arm64', { FAKE_DELAYED_EXIT: '1' });
    assert.deepEqual([oldLinker.status, oldLinker.links], [0, ['delayed', 'normal']], oldLinker.stderr);
    const failing = linkFor('arm64', { FAKE_DELAYED_EXIT: '1', FAKE_LINKER_EXIT: '42' });
    assert.deepEqual([failing.status, failing.links], [42, ['delayed', 'normal']], failing.stderr);
    const intel = linkFor('x86_64', { FAKE_DISASSEMBLY: safe });
    assert.deepEqual([intel.status, intel.links], [0, ['normal']], intel.stderr);

    const missingOrderRes = spawnSync(process.execPath, [selfScript, `@${outerRsp}`], {
      env: {
        ...process.env,
        LPM_REAL_LINKER: fakeLinker,
        LPM_NM_BIN: fakeNm,
        LPM_MACOS_RAW_ORDER_FILE: path.join(rootTmp, 'does-not-exist.order'),
      },
      encoding: 'utf8',
    });
    assert.notEqual(missingOrderRes.status, 0, 'missing order file must fail closed');

    const emptyOrder = path.join(rootTmp, 'unmatched.order');
    fs.writeFileSync(emptyOrder, 'nonexistent_symbol_xyz\n');
    const zeroMatchRes = spawnSync(process.execPath, [selfScript, `@${outerRsp}`], {
      env: {
        ...process.env,
        LPM_REAL_LINKER: fakeLinker,
        LPM_NM_BIN: fakeNm,
        LPM_MACOS_RAW_ORDER_FILE: emptyOrder,
      },
      encoding: 'utf8',
    });
    assert.notEqual(zeroMatchRes.status, 0, 'zero matched symbols must fail closed');
  } finally {
    fs.rmSync(rootTmp, { recursive: true, force: true });
  }
  console.log('macos-order-linker self-test passed');
}

process.exitCode = run(process.argv.slice(2));
