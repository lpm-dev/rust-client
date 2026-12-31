import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import os from "node:os";
import { gunzipSync } from "node:zlib";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

function read(relative) {
  return fs.readFileSync(path.join(repoRoot, relative), "utf8").replaceAll("\r\n", "\n");
}

function jobSource(workflow, job, nextJob) {
  const start = workflow.indexOf(`\n  ${job}:\n`);
  const end = workflow.indexOf(`\n  ${nextJob}:\n`, start + 1);
  assert.notEqual(start, -1, `missing ${job} job`);
  assert.notEqual(end, -1, `missing ${nextJob} job after ${job}`);
  return workflow.slice(start, end);
}

function jobsOf(workflow) {
  const jobs = workflow.slice(workflow.indexOf("\njobs:\n"));
  const headers = [...jobs.matchAll(/^  ([A-Za-z0-9_-]+):\n/gm)];
  return headers.map((header, index) => [
    header[1],
    jobs.slice(header.index, headers[index + 1]?.index ?? jobs.length),
  ]);
}

function stepsOf(job) {
  const start = job.indexOf("\n    steps:\n");
  return start === -1 ? [] : job.slice(start).split("\n      - ").slice(1);
}

// Every step's `run:` script in a workflow, with the line its key is on. A
// block scalar runs until the first non-blank line indented no deeper than
// the key. A job output that happens to be named `run` is not a script.
function runScripts(workflow) {
  const lines = workflow.split("\n");
  const scripts = [];
  let stepsIndent = -1;
  for (let index = 0; index < lines.length; index++) {
    const lineIndent = lines[index].length - lines[index].trimStart().length;
    if (stepsIndent !== -1 && lines[index].trim() !== "" && lineIndent <= stepsIndent) {
      stepsIndent = -1;
    }
    const steps = /^(\s*)steps:\s*$/.exec(lines[index]);
    if (steps) {
      stepsIndent = steps[1].length;
      continue;
    }
    if (stepsIndent === -1) continue;
    const key = /^(\s*)(?:- )?run:(.*)$/.exec(lines[index]);
    if (!key) continue;
    const indent = key[1].length + (lines[index].trimStart().startsWith("- ") ? 2 : 0);
    const value = key[2].trim();
    if (!/^[|>][-+]?$/.test(value)) {
      scripts.push({ line: index + 1, script: value });
      continue;
    }
    const body = [];
    let next = index + 1;
    for (; next < lines.length; next++) {
      const line = lines[next];
      if (line.trim() !== "" && line.length - line.trimStart().length <= indent) break;
      body.push(line);
    }
    scripts.push({ line: index + 1, script: body.join("\n") });
    index = next - 1;
  }
  return scripts;
}

function workflowFiles() {
  const directory = path.join(repoRoot, ".github/workflows");
  return fs
    .readdirSync(directory)
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => `.github/workflows/${name}`);
}

test("nightly and candidate construction survives the unused verification branch being skipped", () => {
  const workflow = read(".github/workflows/release.yml");
  const constructionJobs = [
    ["build", "sign-macos", ["release-metadata"]],
    ["sign-macos", "notarize-macos", ["build", "release-metadata", "release-preflight", "verify-windows-filesystem"]],
    ["notarize-macos", "build-windows", ["sign-macos", "release-metadata"]],
    ["build-windows", "sign-windows", ["release-metadata"]],
    ["sign-windows", "pack-npm-packages", ["build-windows", "release-metadata", "release-preflight", "verify-windows-filesystem"]],
    ["pack-npm-packages", "smoke-npm-packages", ["build", "notarize-macos", "sign-windows", "release-metadata"]],
    ["smoke-npm-packages", "smoke-windows-recovery", ["pack-npm-packages", "release-metadata"]],
    ["release", "smoke-standalone-installer", ["build", "smoke-npm-packages", "release-metadata"]],
    ["smoke-standalone-installer", "seal-candidate", ["release", "release-metadata"]],
  ];

  for (const [job, nextJob, requiredJobs] of constructionJobs) {
    const source = jobSource(workflow, job, nextJob);
    assert.match(
      source,
      /if: >-\n\s+(?:always\(\)|!cancelled\(\)) &&/,
      `${job} must override the implicit skipped-ancestor status check`,
    );
    for (const requiredJob of requiredJobs) {
      assert.match(
        source,
        new RegExp(`needs\\.${requiredJob}\\.result == 'success'`),
        `${job} must fail closed unless ${requiredJob} succeeds`,
      );
    }
  }

  for (const job of ["sign-macos", "sign-windows"]) {
    const source = jobSource(
      workflow,
      job,
      job === "sign-macos" ? "notarize-macos" : "pack-npm-packages",
    );
    assert.match(source, /mode == 'full' && needs\.verify\.result == 'success'/);
    assert.match(
      source,
      /mode == 'candidate' && needs\.verify-candidate-source\.result == 'success'/,
    );
  }
});

test("stable releases build a candidate before promotion creates the tag", () => {
  const workflow = read(".github/workflows/release.yml");
  const downloader = read("scripts/ci/download-verified-artifact.sh");
  const promotionStart = workflow.indexOf("\n  prepare-promotion:\n");
  const promotionEnd = workflow.indexOf("\n  publish-release:\n", promotionStart + 1);
  assert.notEqual(promotionStart, -1);
  assert.notEqual(promotionEnd, -1);
  const promotion = workflow.slice(promotionStart, promotionEnd);

  assert.doesNotMatch(workflow, /^\s+tags:\s*$/m);
  assert.match(workflow, /^\s+- candidate$/m);
  assert.match(workflow, /^\s+- promote$/m);
  assert.match(workflow, /name: Seal stable release candidate/);
  assert.match(workflow, /name: stable-release-candidate-\$\{\{ needs\.release-metadata\.outputs\.version \}\}/);
  assert.match(workflow, /name: stable-release-candidate-[\s\S]*?retention-days: 7/);

  assert.match(promotion, /validate-release-candidate-source\.mjs/);
  assert.match(promotion, /verify-release-candidate\.mjs/);
  assert.match(promotion, /artifact_digest: \$\{\{ steps\.source\.outputs\.artifact_digest \}\}/);
  assert.match(
    promotion,
    /artifact_digest: sha256:\$\{\{ steps\.github-assets\.outputs\['artifact-digest'\] \}\}/,
  );
  assert.match(promotion, /scripts\/ci\/download-verified-artifact\.sh/);
  assert.match(downloader, /actual_digest="sha256:\$\(sha256sum/);
  assert.match(downloader, /actual_digest" != "\$expected_digest/);
  assert.match(promotion, /Create draft and upload exact assets/);
  assert.match(promotion, /Verify the exact draft/);
  assert.match(promotion, /Publish the verified stable release/);
  assert.match(promotion, /Create fresh promotion-time Sigstore proof/);
  assert.match(promotion, /files: promotion-github-release\/\*/);
  assert.match(promotion, /scripts\/ci\/verify-stable-release-signer\.sh/);
  assert.match(promotion, /releases\/latest/);
  assert.match(promotion, /--source-run-id trusted/);
  assert.match(promotion, /stable promotion recovery/i);
  assert.match(workflow, /Keep .*main.*until GitHub, npm, and Homebrew promotion all succeed/);
  assert.match(promotion, /one-day scoped-artifact retention window/);
  assert.doesNotMatch(promotion, /cargo (?:build|rustc)/);
  assert.ok(
    promotion.indexOf("Verify sealed candidate") < promotion.indexOf("Create draft and upload exact assets"),
    "promotion must verify the complete candidate before creating a tag",
  );
});

test("macOS release builds one current binary per target", () => {
  const workflow = read(".github/workflows/release.yml");
  const start = workflow.indexOf("\n  build:\n");
  const end = workflow.indexOf("\n  build-windows:\n", start + 1);
  assert.notEqual(start, -1);
  assert.notEqual(end, -1);
  const build = workflow.slice(start, end);

  assert.doesNotMatch(build, /--target-dir target\/legacy-macos-keychain/);
  assert.match(build, /Preserve app-bundle macOS binary/);
  assert.match(build, /Sign app bundle \(macOS\)/);
  assert.doesNotMatch(build, /Sign raw binary|raw-notary/i);
  assert.doesNotMatch(build, /--features legacy-macos-keychain/);
});

test("every Linux release build links with the swap the arm64 link needs", () => {
  const build = jobSource(read(".github/workflows/release.yml"), "build", "notarize-macos");
  const steps = stepsOf(build);
  const position = (name) => steps.findIndex((step) => step.startsWith(`name: ${name}\n`));
  const swap = position("Add swap for the release link");

  assert.notEqual(swap, -1, "the build job must add swap before linking");
  assert.match(steps[swap], /\n        if: runner\.os == 'Linux'\n/);
  assert.match(steps[swap], /sudo swapon "\$swap"/);
  assert.ok(steps[swap].includes("PORTABLE_GLIBC: ${{ matrix.portable_glibc }}"));
  assert.match(steps[swap], /if \[ "\$PORTABLE_GLIBC" = true \]; then\n\s+echo "::error::\$1"\n\s+exit 1/);
  for (const name of [
    "Build portable GNU Linux binary",
    "Build static musl binary",
    "Build scheduled acceptance binary",
  ]) {
    const linked = position(name);
    assert.notEqual(linked, -1, `missing ${name}`);
    assert.ok(swap < linked, `the swap must be in place before ${name}`);
  }
});

test("GNU Linux requires extra swap for linking while musl can continue without it", {
  skip: process.platform === "win32" && "runs the swap step with bash",
}, () => {
  const build = jobSource(read(".github/workflows/release.yml"), "build", "notarize-macos");
  const scripts = runScripts(build).filter(({ script }) => script.includes("swap=/lpm-release-swap"));
  assert.equal(scripts.length, 1, "missing the swap script");
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-swap-"));
  const bin = path.join(directory, "bin");
  fs.mkdirSync(bin);
  const script = path.join(directory, "swap.sh");
  fs.writeFileSync(script, scripts[0].script.replace(/^ {10}/gm, ""));
  const stub = (name, body) =>
    fs.writeFileSync(path.join(bin, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  stub("df", 'printf "Avail\\n%s\\n" "$FREE_KB"');
  stub(
    "swapon",
    [
      'case "$1" in',
      '  --show=NAME) [ "$ACTIVE" = yes ] && echo /lpm-release-swap; exit 0 ;;',
      "  --show) exit 0 ;;",
      "esac",
      'echo "swapon $*" >> "$LOG"',
      '[ "$SWAPON_FAILS" = yes ] && exit 1',
      "exit 0",
    ].join("\n"),
  );
  stub("sudo", 'echo "sudo $*" >> "$LOG"\n[ "$1" = swapon ] && { shift; exec swapon "$@"; }\nexit 0');
  const run = (arch, freeKb, { active = "no", swaponFails = "no", portable = "true" } = {}) => {
    const log = path.join(directory, "log");
    fs.writeFileSync(log, "");
    const result = spawnSync("bash", [script], {
      encoding: "utf8",
      env: {
        PATH: `${bin}:/usr/bin:/bin`,
        RUNNER_ARCH: arch,
        PORTABLE_GLIBC: portable,
        FREE_KB: freeKb,
        ACTIVE: active,
        SWAPON_FAILS: swaponFails,
        LOG: log,
      },
    });
    return {
      status: result.status,
      output: result.stdout + result.stderr,
      log: fs.readFileSync(log, "utf8"),
    };
  };
  const plenty = String(100 * 1024 * 1024);
  const short = String(20 * 1024 * 1024);
  try {
    for (const arch of ["ARM64", "X64"]) {
      const added = run(arch, plenty);
      assert.equal(added.status, 0, added.output);
      assert.match(added.log, /^sudo fallocate -l 12G \/lpm-release-swap$/m);
      assert.match(added.log, /^swapon \/lpm-release-swap$/m);

      const lowSpace = run(arch, short);
      assert.equal(lowSpace.status, 1, lowSpace.output);
      assert.match(lowSpace.output, /::error::only 20 GB free on \//);
      assert.doesNotMatch(lowSpace.log, /fallocate/);

      const failed = run(arch, plenty, { swaponFails: "yes" });
      assert.equal(failed.status, 1, failed.output);
      assert.match(failed.output, /::error::couldn't add 12 GB of swap/);
      assert.match(failed.log, /^sudo rm -f \/lpm-release-swap$/m);
    }

    const muslShort = run("X64", short, { portable: "false" });
    assert.equal(muslShort.status, 0, muslShort.output);
    assert.match(muslShort.output, /::warning::only 20 GB free on \/.*; building without extra swap/);
    assert.doesNotMatch(muslShort.log, /fallocate/);

    const muslFailed = run("X64", plenty, { portable: "false", swaponFails: "yes" });
    assert.equal(muslFailed.status, 0, muslFailed.output);
    assert.match(muslFailed.output, /::warning::couldn't add 12 GB of swap.*; building without extra swap/);

    const unreadable = run("ARM64", "unknown");
    assert.equal(unreadable.status, 1, unreadable.output);
    assert.match(unreadable.output, /::error::couldn't read the free space on \//);

    const active = run("ARM64", plenty, { active: "yes" });
    assert.equal(active.status, 0, active.output);
    assert.equal(active.log, "", "an active swap file is left as it is");
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("CI and release check all dependency policies without building a Docker action", () => {
  for (const [file, job] of [["ci", "lint"], ["release", "verify"]]) {
    const source = new Map(jobsOf(read(`.github/workflows/${file}.yml`))).get(job);
    assert.doesNotMatch(source, /EmbarkStudios\/cargo-deny-action/);
    const steps = stepsOf(source);
    const install = steps.findIndex((step) => step.includes("tool: cargo-deny@0.22.2\n"));
    assert.ok(install >= 0, `${job} must pin cargo-deny`);
    assert.match(steps[install], /uses: taiki-e\/install-action@[0-9a-f]{40}\b/);
    assert.match(steps[install], /fallback: none/);
    assert.match(
      steps.slice(install + 1).join("\n"),
      /^\s+run: cargo-deny --all-features check --hide-inclusion-graph advisories bans licenses$/m,
    );
  }
});

test("public container pulls in CI and release use a clean Docker client configuration", () => {
  for (const file of ["ci", "release"]) {
    const jobs = jobsOf(read(`.github/workflows/${file}.yml`));
    const pulls = jobs.flatMap(([, job]) => stepsOf(job))
      .filter((step) => /(?:^|[\s(])docker\s+[\w-]+/m.test(step));
    assert.ok(pulls.length > 0);
    for (const step of pulls) {
      assert.ok(step.includes("DOCKER_CONFIG: ${{ runner.temp }}/docker-public\n"), step.split("\n")[0]);
    }
  }
});

test("no release build runs BOLT", () => {
  const boltWorkflowPattern =
    /\bbolt:\s*true\b|\bllvm-bolt\b|\bperf2bolt\b|\bmerge-fdata\b|bolt-optimize\.sh|--emit-relocs|\bENABLE_BOLT\b|\bMATRIX_BOLT\b|--bolt-fdata-dir/i;
  for (const file of [".github/workflows/release.yml", ".github/workflows/ci.yml"]) {
    assert.doesNotMatch(read(file), boltWorkflowPattern, `${file} must not reference BOLT`);
  }
  assert.doesNotMatch(
    read("scripts/pgo-build.sh"),
    /\bllvm-bolt\b|\bperf2bolt\b|\bmerge-fdata\b|bolt-optimize\.sh|--emit-relocs|--bolt-fdata-dir/i,
    "scripts/pgo-build.sh must not invoke BOLT",
  );
  assert.equal(fs.existsSync(path.join(repoRoot, "scripts/release/bolt-optimize.sh")), false);
  assert.equal(fs.existsSync(path.join(repoRoot, "scripts/release/test-bolt-optimize.sh")), false);
});

test("GNU Linux release builds link stripped binaries without BOLT relocations", {
  skip: process.platform === "win32" && "exercises the Linux workflow step with bash",
}, () => {
  const build = new Map(jobsOf(read(".github/workflows/release.yml"))).get("build");
  const step = stepsOf(build).find((candidate) => candidate.startsWith("name: Build portable GNU Linux binary\n"));
  assert.ok(step, "missing Build portable GNU Linux binary step");
  assert.ok(!step.includes("MATRIX_BOLT"), "Build portable GNU Linux binary must not pass MATRIX_BOLT");
  const { script } = runScripts(build).find(({ script }) => script.includes("--features portable-linux") &&
    script.includes("-Cprofile-use=/pgo/merged.profdata"));
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-portable-link-"));
  const write = (name, body) => {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), "#!/bin/bash\nset -eu\n" + body + "\n", { mode: 0o755 });
  };
  try {
    write("bin/rustc", `if [ "$1" = --print ]; then echo "${root}/sysroot"; else echo "host: triple"; fi`);
    write("sysroot/lib/rustlib/triple/bin/llvm-profdata", "exit 0");
    write(
      "bin/docker",
      [
        "forwarded=0",
        'while [ "$#" -gt 0 ]; do',
        '  case "$1" in',
        '    --env|-e)',
        '      if [ "${2:-}" = "RUSTFLAGS" ]; then forwarded=1; fi',
        '      shift 2',
        '      continue',
        '      ;;',
        '    --env=RUSTFLAGS|-e=RUSTFLAGS)',
        '      forwarded=1',
        '      ;;',
        '  esac',
        '  shift',
        'done',
        'if [ "$forwarded" -eq 1 ]; then',
        '  echo "${RUSTFLAGS:-}" >> "$FLAGS_LOG"',
        'else',
        '  echo "<unforwarded>" >> "$FLAGS_LOG"',
        'fi',
      ].join("\n"),
    );
    for (const target of ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]) {
      const log = path.join(root, `flags-${target}`);
      const run = spawnSync("bash", ["-c", script], {
        cwd: root,
        encoding: "utf8",
        env: { PATH: `${root}/bin:/usr/bin:/bin`, HOME: root, RUNNER_TEMP: root, FLAGS_LOG: log,
          RUSTFLAGS: "-D warnings", MATRIX_TARGET: target,
          MATRIX_BUILD_IMAGE: "build", MATRIX_TRAIN_IMAGE: "node", RUST_TOOLCHAIN: "1" },
      });
      assert.equal(run.status, 0, run.stderr);
      const lines = fs.readFileSync(log, "utf8").trim().split("\n");
      assert.equal(lines.length, 3, "expected Pass 1 build, training, and Pass 2 build docker calls");
      assert.match(lines[0], /^-D warnings --remap-path-prefix=\/work=\/lpm --remap-path-prefix=\/cargo=\/c -Cprofile-generate=\/pgo\/profraw/);
      assert.equal(lines[1], "<unforwarded>");
      const flags = lines[2];
      assert.match(
        flags,
        /^-D warnings --remap-path-prefix=\/work=\/lpm --remap-path-prefix=\/cargo=\/c -Cprofile-use=\/pgo\/merged\.profdata -C link-arg=-Wl,--icf=safe -C link-arg=-Wl,--symbol-ordering-file=\/pgo\/lpm-linux\.order -C link-arg=-Wl,--no-warn-symbol-ordering$/,
      );
      assert.doesNotMatch(flags, /-Cstrip=none|--emit-relocs/);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("both GNU Linux binaries are checked for hardening after they are staged", () => {
  const steps = stepsOf(new Map(jobsOf(read(".github/workflows/release.yml"))).get("build"));
  const stage = steps.findIndex((step) => step.startsWith("name: Stage non-macOS binary\n"));
  const check = steps.findIndex((step) => step.includes('scripts/release/check-release-elf.sh "$MATRIX_BINARY"'));
  assert.ok(stage >= 0 && stage < check, "the staged binary must be checked");
  assert.match(steps[check], /\n        if: matrix\.portable_glibc == true\n/);
});

test("a Linux release binary without hardening or with symbols is refused", {
  skip: process.platform === "win32" && "runs the check with bash",
}, () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-elf-"));
  const headers = {
    l: [
      "  LOAD           0x000000 0x0 0x0 0x100 0x100 R   0x1000",
      "  LOAD           0x001000 0x1000 0x1000 0x100 0x100 R E 0x1000",
      "  LOAD           0x002000 0x2000 0x2000 0x100 0x100 RW  0x1000",
      "  GNU_RELRO      0x002000 0x2000 0x2000 0x100 0x100 R   0x1",
      "  GNU_STACK      0x000000 0x0 0x0 0x000000 0x000000 RW  0x10",
    ],
    d: [" 0x000000000000001e (FLAGS)              BIND_NOW"],
    S: ["  [ 1] .text             PROGBITS        0000000000001000 001000 000100 00  AX  0   0 16"],
    h: ["  Type:                              DYN (Position-Independent Executable file)"],
  };
  const check = (changes = {}, options = []) => {
    const tables = { ...headers, ...changes };
    fs.writeFileSync(
      path.join(root, "readelf"),
      `#!/bin/bash\ncase "$1" in ${Object.entries(tables).map(([flag, lines]) =>
        `-${flag}W) cat <<'EOF'\n${lines.join("\n")}\nEOF\n;;`).join("\n")}\nesac\n`,
      { mode: 0o755 },
    );
    return spawnSync("bash", [path.join(repoRoot, "scripts/release/check-release-elf.sh"), ...options, "lpm"], {
      encoding: "utf8",
      env: { PATH: `${root}:/usr/bin:/bin` },
    });
  };
  const without = (name) => headers.l.filter((line) => !line.includes(name));
  try {
    const accepted = check();
    assert.equal(accepted.status, 0, accepted.stderr);
    for (const [change, reason] of [
      [{ l: without("GNU_RELRO") }, /missing GNU_RELRO/],
      [{ d: [" 0x0000000000000001 (NEEDED)  Shared library: [libc.so.6]"] }, /missing BIND_NOW/],
      [{ l: headers.l.map((line) => line.replace("RW  0x10", "RWE 0x10")) }, /missing non-executable GNU_STACK/],
      [{ l: without("GNU_STACK") }, /missing non-executable GNU_STACK/],
      [{ l: headers.l.map((line) => line.replace("RW  0x1000", "RWE 0x1000")) }, /writable and executable/],
      [{ S: [...headers.S, "  [30] .symtab           SYMTAB          0000000000000000 003000 000100 18     31   2  8"] },
        /symbol table was not stripped/],
    ]) {
      const refused = check(change);
      assert.equal(refused.status, 1);
      assert.match(refused.stderr, reason);
    }

    const bindNowInFlags1 = [" 0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE"];
    for (const [change, options] of [[{ d: bindNowInFlags1 }, []], [{}, ["--static"]]]) {
      const allowed = check(change, options);
      assert.equal(allowed.status, 0, allowed.stderr);
    }
    for (const [change, reason] of [
      [{ h: ["  Type:                              EXEC (Executable file)"] }, /static binary is not PIE/],
      [{ l: [...headers.l, "  INTERP         0x000318 0x318 0x318 0x00001c 0x00001c R   0x1"] },
        /requires a runtime ELF interpreter/],
      [{ d: [...headers.d, " 0x0000000000000001 (NEEDED)  Shared library: [libc.so.6]"] },
        /has dynamic library dependencies/],
    ]) {
      const refused = check(change, ["--static"]);
      assert.equal(refused.status, 1);
      assert.match(refused.stderr, reason);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("every release build target enforces a release binary size budget", async () => {
  const { MAX_BINARY_MIB_BY_TARGET } = await import(
    pathToFileURL(path.join(repoRoot, "scripts/release/check-release-size.mjs")).href
  );
  const workflow = read(".github/workflows/release.yml");
  const jobs = new Map(jobsOf(workflow));
  const unixSteps = stepsOf(jobs.get("build"));
  const windowsSteps = stepsOf(jobs.get("build-windows"));

  const macBuild = unixSteps.findIndex((step) => step.startsWith("name: Build (PGO + macOS temporal order_file)\n"));
  const macSizeCheck = unixSteps.findIndex((step) => step.startsWith("name: Verify macOS binary size budget\n"));
  const macUpload = unixSteps.findIndex((step) => step.startsWith("name: Preserve app-bundle macOS binary\n"));
  assert.ok(
    macBuild >= 0 && macBuild < macSizeCheck && macSizeCheck < macUpload,
    "macOS size check must run after building and before uploading",
  );
  assert.match(unixSteps[macSizeCheck], /^        if: runner\.os == 'macOS'$/m);
  assert.match(unixSteps[macSizeCheck], /scripts\/release\/check-release-size\.mjs/);
  assert.doesNotMatch(unixSteps[macSizeCheck], /--max-mib/);

  const linuxStage = unixSteps.findIndex((step) => step.startsWith("name: Stage non-macOS binary\n"));
  const linuxSizeCheck = unixSteps.findIndex((step) => step.startsWith("name: Verify non-macOS binary size budget\n"));
  const linuxUpload = unixSteps.findIndex((step) => step.startsWith("name: Upload non-macOS artifact\n"));
  assert.ok(
    linuxStage >= 0 && linuxStage < linuxSizeCheck && linuxSizeCheck < linuxUpload,
    "Linux size check must run after staging and before uploading",
  );
  assert.match(unixSteps[linuxSizeCheck], /^        if: runner\.os != 'macOS'$/m);
  assert.match(unixSteps[linuxSizeCheck], /scripts\/release\/check-release-size\.mjs/);
  assert.doesNotMatch(unixSteps[linuxSizeCheck], /--max-mib/);

  const winStage = windowsSteps.findIndex((step) => step.startsWith("name: Stage unsigned binaries\n"));
  const winSizeCheck = windowsSteps.findIndex((step) => step.startsWith("name: Verify Windows binary size budget\n"));
  const winUpload = windowsSteps.findIndex((step) => step.startsWith("name: Upload immutable unsigned binaries\n"));
  assert.ok(
    winStage >= 0 && winStage < winSizeCheck && winSizeCheck < winUpload,
    "Windows size check must run after staging and before uploading",
  );
  assert.match(windowsSteps[winSizeCheck], /scripts\/release\/check-release-size\.mjs/);
  assert.doesNotMatch(windowsSteps[winSizeCheck], /--max-mib/);

  const expectedTargets = [
    ...jobs.get("build").matchAll(/^\s+- target: ([a-z0-9_-]+)$/gm),
    ...jobs.get("build-windows").matchAll(/^\s+- target: ([a-z0-9_-]+)$/gm),
  ].map((match) => match[1]);
  assert.ok(expectedTargets.length >= 7, "expected all release target triples");
  for (const target of expectedTargets) {
    assert.ok(
      Object.hasOwn(MAX_BINARY_MIB_BY_TARGET, target) &&
        Number.isFinite(MAX_BINARY_MIB_BY_TARGET[target]) &&
        MAX_BINARY_MIB_BY_TARGET[target] > 0,
      `missing size budget for release target ${target}`,
    );
  }
});

test("every release build target applies consistent --remap-path-prefix across PGO passes and helpers", () => {
  const workflow = read(".github/workflows/release.yml");
  const jobs = new Map(jobsOf(workflow));
  const unixSteps = stepsOf(jobs.get("build"));
  const windowsSteps = stepsOf(jobs.get("build-windows"));

  for (const name of [
    "Build (PGO + macOS temporal order_file)",
    "Build portable GNU Linux binary",
    "Build static musl binary",
  ]) {
    const step = unixSteps.find((candidate) => candidate.startsWith(`name: ${name}\n`));
    assert.ok(step, `missing ${name}`);
    assert.match(step, /--remap-path-prefix=[^ \n]+=\/lpm/, `${name} must remap repo root`);
    assert.match(step, /--remap-path-prefix=[^ \n]+=\/c/, `${name} must remap cargo home`);
    assert.match(
      step,
      /\$(?:BASE|ORIG)_RUSTFLAGS\s+-Cprofile-generate=/,
      `${name} Pass 1 must inherit remapped RUSTFLAGS`,
    );
    assert.match(
      step,
      /\$(?:BASE|ORIG)_RUSTFLAGS\s+-Cprofile-use=/,
      `${name} Pass 2 must inherit remapped RUSTFLAGS`,
    );
  }

  const winRemap = windowsSteps.findIndex((step) => step.startsWith("name: Configure release path remapping\n"));
  const winPgo = windowsSteps.findIndex((step) => step.startsWith("name: Build CLI (PGO)\n"));
  const winCli = windowsSteps.findIndex((step) => step.startsWith("name: Build CLI\n"));
  const winHelper = windowsSteps.findIndex((step) => step.startsWith("name: Build sandbox helper\n"));
  assert.ok(
    winRemap >= 0 && winRemap < winPgo && winRemap < winCli && winRemap < winHelper,
    "Windows release path remapping must run before CLI and sandbox helper builds",
  );
  assert.match(windowsSteps[winRemap], /--remap-path-prefix=\$repoDir=\/lpm/);
  assert.match(windowsSteps[winRemap], /--remap-path-prefix=\$cargoHome=\/c/);
  assert.match(windowsSteps[winRemap], /\$env:GITHUB_ENV/);
  assert.match(windowsSteps[winPgo], /\$origRustflags -Cprofile-generate=/);
  assert.match(windowsSteps[winPgo], /\$origRustflags -Cprofile-use=/);
});

test("release binary size check accepts within-budget binaries and refuses empty, oversized, symlinked-oversized, or invalid inputs", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-size-"));
  const script = path.join(repoRoot, "scripts/release/check-release-size.mjs");
  try {
    const small = path.join(root, "small-bin");
    fs.writeFileSync(small, Buffer.alloc(1024));
    const empty = path.join(root, "empty-bin");
    fs.writeFileSync(empty, Buffer.alloc(0));

    const ok = spawnSync(process.execPath, [script, "--target", "aarch64-apple-darwin", "--binary", small], {
      encoding: "utf8",
    });
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /Release binary size OK for aarch64-apple-darwin:/);

    const emptyRun = spawnSync(process.execPath, [script, "--target", "aarch64-apple-darwin", "--binary", empty], {
      encoding: "utf8",
    });
    assert.equal(emptyRun.status, 1);
    assert.match(emptyRun.stderr, /Release binary is empty/);

    const tooBig = spawnSync(
      process.execPath,
      [script, "--target", "aarch64-apple-darwin", "--binary", small, "--max-mib", "0.0005"],
      { encoding: "utf8" },
    );
    assert.equal(tooBig.status, 1);
    assert.match(tooBig.stderr, /exceeds its 0\.0005 MiB budget/);

    const unknown = spawnSync(
      process.execPath,
      [script, "--target", "riscv64-unknown-none", "--binary", small],
      { encoding: "utf8" },
    );
    assert.equal(unknown.status, 1);
    assert.match(unknown.stderr, /No release binary size budget is configured/);

    const proto = spawnSync(
      process.execPath,
      [script, "--target", "toString", "--binary", small],
      { encoding: "utf8" },
    );
    assert.equal(proto.status, 1);
    assert.match(proto.stderr, /No release binary size budget is configured/);

    const missingValue = spawnSync(
      process.execPath,
      [script, "--target", "--binary", small],
      { encoding: "utf8" },
    );
    assert.equal(missingValue.status, 1);
    assert.match(missingValue.stderr, /--target requires a value/);

    if (process.platform !== "win32") {
      const symlinkedScript = path.join(root, "check-release-size-link.mjs");
      fs.symlinkSync(script, symlinkedScript);
      const viaSymlink = spawnSync(
        process.execPath,
        [symlinkedScript, "--target", "aarch64-apple-darwin", "--binary", small, "--max-mib", "0.0005"],
        { encoding: "utf8" },
      );
      assert.equal(viaSymlink.status, 1);
      assert.match(viaSymlink.stderr, /exceeds its 0\.0005 MiB budget/);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("releases ship a signed compressed copy beside each Linux and Windows binary", {
  skip: process.platform === "win32" && "runs the release steps with bash",
}, () => {
  const release = new Map(jobsOf(read(".github/workflows/release.yml"))).get("release");
  const scripts = runScripts(release).map(({ script }) => script);
  const compress = scripts.findIndex((script) => script.includes("gzip -n -c"));
  const checksums = scripts.findIndex((script) => script.includes("> SHA256SUMS.txt"));
  assert.ok(compress >= 0 && compress < checksums, "binaries must be compressed before they are listed");

  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-assets-"));
  try {
    const binaries = [
      "lpm-linux-x64", "lpm-linux-x64-musl", "lpm-linux-arm64", "lpm-win32-x64.exe", "lpm-win32-arm64.exe",
    ];
    const others = [
      "lpm-darwin-arm64.zip", "lpm-darwin-x64.zip",
      "lpm-sandbox-helper-win32-x64.exe", "lpm-sandbox-helper-win32-arm64.exe",
    ];
    for (const name of [...binaries, ...others]) fs.writeFileSync(path.join(directory, name), `bytes of ${name}`);
    fs.mkdirSync(path.join(directory, "bin"));
    fs.writeFileSync(
      path.join(directory, "bin/sha256sum"),
      '#!/bin/sh\nif [ -x /usr/bin/sha256sum ]; then exec /usr/bin/sha256sum "$@"; fi\nexec shasum -a 256 "$@"\n',
      { mode: 0o755 },
    );
    for (const script of [scripts[compress], scripts[checksums]]) {
      const run = spawnSync("bash", ["-c", script], {
        cwd: directory,
        encoding: "utf8",
        env: { PATH: `${directory}/bin:${process.env.PATH}` },
      });
      assert.equal(run.status, 0, run.stderr);
    }
    const manifest = fs.readFileSync(path.join(directory, "SHA256SUMS.txt"), "utf8");
    const listed = new Map(manifest.trim().split("\n").map((line) => line.split("  ").reverse()));
    assert.deepEqual(
      [...listed.keys()].sort(),
      [...binaries, ...others, ...binaries.map((name) => `${name}.gz`)].sort(),
    );
    for (const name of binaries) {
      const compressed = fs.readFileSync(path.join(directory, `${name}.gz`));
      assert.equal(gunzipSync(compressed).toString(), `bytes of ${name}`);
      assert.equal(listed.get(`${name}.gz`), createHash("sha256").update(compressed).digest("hex"));
    }
    // Released updaters refuse a longer list.
    assert.ok(Buffer.byteLength(manifest) < 4 * 1024);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("the update check of the newest release serves every file an updater may ask for", () => {
  const trust = read(".github/workflows/release-trust.yml");
  const job = new Map(jobsOf(trust)).get("previous-stable-updates-to-newest");
  const { script } = runScripts(job).find(({ script }) => script.includes("gh release download"));
  for (const pattern of ["SHA256SUMS.txt", "SHA256SUMS.txt.sigstore", '"$ASSET"', '"$ASSET.gz"']) {
    assert.ok(script.includes(`--pattern ${pattern}`), pattern);
  }
});

test("candidate runs require the fast macOS release preflight", () => {
  const workflow = read(".github/workflows/release.yml");
  const preflight = read(".github/workflows/release-preflight.yml");

  assert.match(workflow, /uses: \.\/\.github\/workflows\/release-preflight\.yml/);
  assert.match(preflight, /APPLE_DEVELOPER_ID_P12_BASE64/);
  assert.match(preflight, /APPLE_CLI_PROVISIONING_PROFILE_BASE64/);
  assert.match(preflight, /test-macos-keychain-search-list\.sh/);
  assert.match(preflight, /notarytool history/);
  assert.match(preflight, /release-api-contract\.test\.mjs/);
});

test("macOS notarization retries submissions and resumes polling by submission ID", () => {
  const workflow = read(".github/workflows/release.yml");
  const helper = read("scripts/ci/notarize-with-retry.sh");

  assert.match(workflow, /scripts\/ci\/notarize-with-retry\.sh/);
  assert.match(helper, /notarytool submit/);
  assert.match(helper, /notarytool info/);
  assert.match(helper, /submission_id/);
  assert.match(helper, /MAX_SUBMIT_ATTEMPTS/);
  assert.match(workflow, /Persist notarization submission IDs before polling/);
  assert.match(workflow, /notarization-state-\$\{\{ matrix\.binary \}\}-\$\{\{ github\.run_attempt \}\}/);
  assert.ok(
    workflow.indexOf("LPM_NOTARY_MODE=submit") <
      workflow.indexOf("Persist notarization submission IDs before polling"),
  );
  assert.ok(
    workflow.indexOf("Persist notarization submission IDs before polling") <
      workflow.indexOf("LPM_NOTARY_MODE=poll"),
  );
  assert.doesNotMatch(workflow, /notarytool submit .*--wait/);
  const packStart = workflow.indexOf("\n  pack-npm-packages:\n");
  const packEnd = workflow.indexOf("\n  smoke-npm-packages:\n", packStart + 1);
  const pack = workflow.slice(packStart, packEnd);
  assert.match(pack, /needs:[\s\S]*?- notarize-macos/);
});

test("macOS signing checks the release executable for UI frameworks before assembling the app", () => {
  const signing = new Map(jobsOf(read(".github/workflows/release.yml"))).get("sign-macos");
  const check = signing.indexOf('"$GITHUB_WORKSPACE/scripts/ci/check-macos-ui-frameworks.sh" "$RUNNER_TEMP/lpm-rs-app-bundle"');
  const assemble = signing.indexOf('"$GITHUB_WORKSPACE/scripts/assemble-macos-app.sh"');
  assert.ok(check >= 0 && check < assemble);
});

test("the update gate can install a previous stable below the installer's version floor", () => {
  // The floor rises to each new stable, and until the next nightly the gate
  // updates from the stable before it.
  const install = read("scripts/ci/previous-stable-update-gate.sh")
    .replaceAll("\\\n", " ")
    .split("\n")
    .find((line) => line.includes('sh "$repo_root/install.sh"'));
  assert.match(install ?? "", /LPM_INSTALL_VERSION="v\$previous"/);
  assert.match(install, /LPM_INSTALL_MIN_VERSION_OVERRIDE=1/);
});

test("only the Apple silicon build can move to another runner, never a job with signing secrets", () => {
  const users = jobsOf(read(".github/workflows/release.yml"))
    .filter(([, source]) => source.includes("vars.RELEASE_MACOS_ARM64_RUNNER"))
    .map(([name]) => name);
  assert.deepEqual(users, ["build"]);
  assert.equal(read(".github/workflows/release.yml").split("vars.RELEASE_MACOS_ARM64_RUNNER").length, 2);
});

test("the Apple silicon release links with Xcode 27 and opens its delayed frameworks on macOS 15", () => {
  const jobs = new Map(jobsOf(read(".github/workflows/release.yml")));
  const smoke = "bash scripts/ci/smoke-macos-frameworks.sh ";
  // Only the release build finds out that an older linker can't delay them.
  assert.match(
    jobs.get("build"),
    /- target: aarch64-apple-darwin\n {12}os: \$\{\{ needs\.release-metadata\.outputs\.channel == 'stable' && vars\.RELEASE_MACOS_ARM64_RUNNER \|\| 'xcode-27' \}\}\n/,
  );
  assert.match(jobs.get("build"), /^ {4}runs-on: \$\{\{ matrix\.os \}\}$/m);
  const build = stepsOf(jobs.get("build")).find((source) => source.includes(smoke));
  assert.match(build ?? "", /LINKER=\$PWD\/scripts\/release\/macos-order-linker\.mjs"\n +"LPM_MACOS_RAW_ORDER_FILE=/);
  // A stable release must not lose the faster start without anyone noticing.
  assert.match(build, /REQUIRE_DELAYED_FRAMEWORKS: \$\{\{ needs\.release-metadata\.outputs\.channel == 'stable' && vars\.ALLOW_SLOWER_MACOS_START != 'true' \}\}/);
  const packages = jobs.get("smoke-npm-packages");
  assert.match(packages, /- platform: darwin-arm64\n {12}os: macos-15\n/);
  const step = stepsOf(packages).find((source) => source.includes(smoke));
  assert.match(step ?? "", /^ {8}if: runner\.os == 'macOS'$/m);
  // Under the release signature dyld wouldn't show that a framework opened.
  assert.match(step, /codesign --force --sign - "\$RUNNER_TEMP\/lpm-rs"\n +bash scripts\/ci\/smoke-macos-frameworks\.sh "\$RUNNER_TEMP\/lpm-rs"/);
});

test("ordinary builds never delay macOS frameworks, which only the release's linker script checks", () => {
  for (const file of ["crates/lpm-cli/build.rs", ".cargo/config.toml"]) {
    assert.doesNotMatch(read(file), /-delay_framework/);
  }
  assert.match(read("scripts/release/macos-order-linker.mjs"), /-Wl,-delay_framework,/);
});

test("macOS signing and ticket checks outlast transient Apple service failures", () => {
  const workflow = read(".github/workflows/release.yml");
  const preflight = read(".github/workflows/release-preflight.yml");
  const ci = read(".github/workflows/ci.yml");

  assert.match(
    workflow,
    /scripts\/ci\/with-apple-service-retry\.sh" codesign \\\n\s+--force --timestamp --options runtime/,
  );
  assert.doesNotMatch(
    workflow,
    /^\s*(\/usr\/bin\/)?codesign [^\n]*--timestamp/m,
    "timestamped signatures must retry the timestamp authority",
  );
  assert.doesNotMatch(workflow, /xcrun stapler/, "stapler must retry the ticketing service");
  assert.deepEqual(
    [...workflow.matchAll(/with-apple-service-retry\.sh stapler (staple|validate) /g)].map(
      match => match[1],
    ),
    ["staple", "validate", "validate"],
  );
  assert.match(preflight, /bash scripts\/ci\/test-with-apple-service-retry\.sh/);
  assert.match(ci, /bash scripts\/ci\/test-with-apple-service-retry\.sh/);
});

test("Windows signing registers the PowerShell Gallery before the signing action installs from it", () => {
  const signingJobs = [];
  const workflows = fs
    .readdirSync(path.join(repoRoot, ".github/workflows"))
    .filter(name => /\.ya?ml$/.test(name))
    .sort();
  for (const file of workflows) {
    for (const [job, source] of jobsOf(read(`.github/workflows/${file}`))) {
      const steps = stepsOf(source);
      const signing = steps.findIndex(step => /\buses: azure\/artifact-signing-action@/.test(step));
      if (signing === -1) continue;
      signingJobs.push(`${file}:${job}`);

      const registration = steps.findIndex(step => /Register-PSRepository -Default/.test(step));
      assert.ok(
        registration !== -1 && registration < signing,
        `${file}:${job} must register PSGallery before the signing action installs its module`,
      );
      const step = steps[registration];
      assert.match(step, /\n        shell: pwsh\n/, `${file}:${job} must register PSGallery for pwsh`);
      assert.doesNotMatch(
        step,
        /^        (if|continue-on-error):/m,
        `${file}:${job} must always register PSGallery, and fail if it can't`,
      );
      assert.match(
        step,
        /if \(-not \(Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue\)\) \{\n\s+Register-PSRepository -Default\n(?:\s+#.*\n)*\s+\$global:LASTEXITCODE = 0\n\s+\}\n\s+Get-PSRepository -Name PSGallery \|/,
        `${file}:${job} must register PSGallery only when it is missing, let the check after it decide the step's result, then confirm it is there`,
      );
    }
  }
  for (const job of ["release.yml:sign-windows", "windows-signing-smoke.yml:sign"]) {
    assert.ok(signingJobs.includes(job), `expected ${job} to use the signing action`);
  }
});

test("candidate smoke and sealing hard-enforce uploaded artifact digests", () => {
  const workflow = read(".github/workflows/release.yml");
  for (const [jobName, nextJob] of [
    ["smoke-npm-packages", "smoke-windows-recovery"],
    ["smoke-standalone-installer", "seal-candidate"],
    ["seal-candidate", "prepare-promotion"],
  ]) {
    const start = workflow.indexOf(`\n  ${jobName}:\n`);
    const next = workflow.indexOf(`\n  ${nextJob}:\n`, start + 4);
    assert.notEqual(start, -1, `missing ${jobName}`);
    assert.notEqual(next, -1, `missing ${nextJob}`);
    const job = workflow.slice(start, next);
    assert.match(job, /scripts\/ci\/download-verified-artifact\.sh/);
    assert.match(job, /ARTIFACT_DIGEST:/);
  }
});

test("macOS standalone smoke keeps its bounded server-start counter", () => {
  const workflow = read(".github/workflows/release.yml");
  const start = workflow.indexOf("python3 -m http.server 8765 --bind 127.0.0.1");
  const end = workflow.indexOf("# Exercise the real compatibility path", start + 1);
  const serverWait = workflow.slice(start, end);
  assert.match(serverWait, /for attempt in \{1\.\.30\}; do/);
  assert.match(serverWait, /if \[ "\$attempt" -eq 30 \]; then/);
});

test("promotion waits for the correlated Homebrew update", () => {
  const promotion = read(".github/workflows/release.yml");

  assert.match(promotion, /correlation_id/);
  assert.match(promotion, /Await correlated Homebrew workflow/);
  assert.match(promotion, /actions\/runs/);
  assert.match(promotion, /conclusion.*success/);
});

test("the Homebrew update reaches the tap only with a per-run app token scoped to it", () => {
  const workflow = read(".github/workflows/release.yml");
  const job = jobsOf(workflow).find(([name]) => name === "update-homebrew")?.[1];
  assert.ok(job, "missing update-homebrew job");

  assert.doesNotMatch(workflow, /HOMEBREW_TAP_TOKEN/, "no job may use the long-lived tap token");
  const mint = stepsOf(job).find((step) => step.startsWith("name: Create a token for the Homebrew tap"));
  assert.ok(mint, "update-homebrew must mint its own tap token");
  assert.match(mint, /uses: actions\/create-github-app-token@[0-9a-f]{40} #/);
  assert.match(mint, /client-id: \$\{\{ vars\.HOMEBREW_APP_CLIENT_ID \}\}/);
  assert.match(mint, /private-key: \$\{\{ secrets\.HOMEBREW_APP_PRIVATE_KEY \}\}/);
  assert.match(mint, /owner: lpm-dev\n\s+repositories: homebrew-lpm\n/);
  assert.match(mint, /permission-contents: write\n\s+permission-actions: read\n/);
  assert.doesNotMatch(mint, /permission-(?!contents|actions)/, "the token needs no other permission");

  const tapSteps = ["Dispatch correlated Homebrew update", "Await correlated Homebrew workflow"];
  for (const step of stepsOf(job)) {
    const token = step.match(/GH_TOKEN: (.+)/)?.[1];
    if (tapSteps.some((name) => step.startsWith(`name: ${name}`))) {
      assert.equal(token, "${{ steps.tap-token.outputs.token }}", step.split("\n")[0]);
    } else if (token !== undefined) {
      assert.equal(token, "${{ github.token }}", `${step.split("\n")[0]} must not hold the tap token`);
    }
  }
});

// The `run:` script of a workflow step, without its indentation.
function runOf(step) {
  const body = step.split("\n        run: |\n")[1];
  assert.ok(body !== undefined, `${step.split("\n")[0]} has no run block`);
  const lines = body.split("\n").map((line) => line.replace(/^ {10}/, ""));
  while (lines.at(-1)?.trim() === "") lines.pop();
  return lines.join("\n");
}

// The only scripts that run with the release-tags token in their environment.
const publisherScripts = {
  "finalize-promotion-release": [
    "set -euo pipefail",
    "if [[ ! \"$RELEASE_ID\" =~ ^[1-9][0-9]*$ ]]; then",
    "  echo \"::error::The verified draft has no release ID.\"",
    "  exit 1",
    "fi",
    "# A replaced asset gets a new ID, so this also catches assets swapped after they were verified.",
    "gh api \"repos/${GITHUB_REPOSITORY}/releases/${RELEASE_ID}\" > \"$RUNNER_TEMP/draft-before-publish.json\"",
    "verified='[.draft, .tag_name, .target_commitish, ([.assets[] | [.id, .name, .size, .digest]] | sort)]'",
    "before=$(jq -ce \"$verified\" \"$RUNNER_TEMP/draft-before-publish.json\")",
    "expected=$(jq -ce \"$verified\" \"$RUNNER_TEMP/draft-release.json\")",
    "if [ \"$before\" != \"$expected\" ]; then",
    "  echo \"::error::Draft $RELEASE_ID changed after it was verified; refusing to publish.\"",
    "  exit 1",
    "fi",
    "if tag_lookup=$(gh api \"repos/${GITHUB_REPOSITORY}/git/ref/tags/${RELEASE_TAG}\" 2>&1); then",
    "  echo \"::error::Tag $RELEASE_TAG appeared after the draft was verified; refusing to publish.\"",
    "  exit 1",
    "fi",
    "case \"$tag_lookup\" in",
    "  *\"(HTTP 404)\"*) ;;",
    "  *)",
    "    echo \"::error::Could not confirm that tag $RELEASE_TAG is absent; refusing to publish.\"",
    "    exit 1",
    "    ;;",
    "esac",
    "# Publishing the draft creates its tag, and only the release-tags app may create v* tags.",
    "GH_TOKEN=\"$RELEASE_TAGS_TOKEN\" gh api --method PATCH \"repos/${GITHUB_REPOSITORY}/releases/${RELEASE_ID}\" \\",
    "  -F draft=false \\",
    "  -F prerelease=false \\",
    "  -f make_latest=true >/dev/null",
  ].join("\n"),
  "publish-release": [
    "set -euo pipefail",
    "release_id=$(gh api --paginate \"repos/${GITHUB_REPOSITORY}/releases?per_page=100\" \\",
    "  --jq \".[] | select(.tag_name == \\\"${RELEASE_TAG}\\\" and .draft == true) | .id\")",
    "if [ -z \"$release_id\" ] || [ \"$(printf '%s\\n' \"$release_id\" | wc -l | tr -d ' ')\" != \"1\" ]; then",
    "  echo \"::error::Expected exactly one draft release for $RELEASE_TAG.\"",
    "  exit 1",
    "fi",
    "# `lpm self-update` binds a main-signed stable release to its version",
    "# through this target, and the signing-policy gate assumed it.",
    "draft_target=$(gh api \"repos/${GITHUB_REPOSITORY}/releases/${release_id}\" --jq .target_commitish)",
    "if [ \"$draft_target\" != \"$GITHUB_SHA\" ]; then",
    "  echo \"::error::Draft target is $draft_target, expected the signed source commit $GITHUB_SHA.\"",
    "  exit 1",
    "fi",
    "# Publishing the draft creates its tag, and only the release-tags app may create v* tags.",
    "GH_TOKEN=\"$RELEASE_TAGS_TOKEN\" gh api --method PATCH \"repos/${GITHUB_REPOSITORY}/releases/${release_id}\" \\",
    "  -F draft=false \\",
    "  -f make_latest=\"$MAKE_LATEST\" >/dev/null",
  ].join("\n"),
};

// Whether a command line runs `git tag` or `git push`: options before the subcommand are skipped,
// and -C and -c take a value. Tokens are read one at a time, so the scan stays linear.
function runsGitTagOrPush(text) {
  for (const match of text.matchAll(/\bgit\b/g)) {
    const rest = text.slice(match.index + 3).split("\n", 1)[0];
    const tokens = rest.match(/"[^"]*"|'[^']*'|\S+/g) ?? [];
    let index = 0;
    while (index < tokens.length && tokens[index].startsWith("-")) {
      index += tokens[index] === "-C" || tokens[index] === "-c" ? 2 : 1;
    }
    if (tokens[index] === "tag" || tokens[index] === "push") return true;
  }
  return false;
}

// Whether a workflow step or script could create a git tag, directly or by publishing a release.
// It errs toward flagging: a flagged command must be shown not to create a v* tag before it is allowed.
function createsTag(text, { workflow = true } = {}) {
  const forms = [
    // A release's draft field set to anything but a literal true, as a gh field, JSON, a YAML
    // action input, a CLI flag or a JS property.
    /(?:-[Ff]\s+|--(?:raw-)?field\s+)draft=(?!true\b)/,
    /"draft"\s*:(?!\s*true\b)/,
    /--draft=(?!true\b)/,
    /\bdraft\s*:\s*false\b/,
    /["']git["']\s*,\s*\[?\s*["'](?:tag|push)["']/,
    /\b(?:createRelease|createRef|updateRelease|createTag)\b/,
    /\/git\/refs\b/,
    /gh release create\b/,
    /uses:\s*(?!softprops\/action-gh-release@)\S*(?:release|tag|push)\S*@/,
    // The releases collection in the API itself, by path or under an interpolated base: creating a
    // release there publishes it unless it is a draft, and gh switches to POST when given fields.
    /\brepos\/[^\s"'`]*\/releases(?![\w/?-])/,
    /\}\/releases(?![\w/?-])/,
  ];
  // A workflow's release action takes `draft:` as an input; in a script that is any object property.
  if (workflow) forms.push(/^\s*draft:(?!\s*true\b)/m);
  return runsGitTagOrPush(text) || forms.some((form) => form.test(text));
}

test("the tag-creation scan flags each way a workflow could create a tag", () => {
  for (const text of [
    'gh api --method POST "repos/x/releases" -f tag_name=v9.9.9',
    'gh api -X POST repos/x/releases \\\n  -f tag_name=v9',
    `gh api repos/x/releases --input - <<< '{"tag_name":"v9","draft":false}'`,
    "gh release edit v9 --draft=false",
    "git -C . push origin v9.9.9",
    "git tag v9.9.9",
    "await github.rest.git.createRef({ ref: 'refs/tags/v9' })",
    "uses: ncipollo/release-action@0123456789abcdef0123456789abcdef01234567",
    "gh release create v9 --target main",
    "gh api repos/x/releases -f tag_name=v9",
    "github.request('POST /repos/{owner}/{repo}/releases', { tag_name: 'v9' })",
    'gh release edit "$TAG" --draft=0',
    '-F draft="$draft"',
    "uses: mathieudutour/github-tag-action@0123456789abcdef0123456789abcdef01234567",
    "uses: ad-m/github-push-action@0123456789abcdef0123456789abcdef01234567",
    "        with:\n          draft: false",
    'git -C "a b" push origin v9',
    "git --no-pager -c user.name=x push origin v9",
    'execFileSync("git", ["push", "origin", "v9"])',
    "subprocess.run(['git', 'tag', 'v9'])",
    "gh api -XPOST repos/x/releases --input body.json",
    "await fetch(`${base}/releases`, { method: 'POST' })",
  ]) {
    assert.ok(createsTag(text), text);
  }
  for (const text of [
    'gh api --method POST \\\n  "repos/x/releases/generate-notes" \\\n  -f tag_name="$RELEASE_TAG"',
    'gh api "repos/x/releases?per_page=100"',
    'gh api --method DELETE "repos/x/releases/1"',
    'gh api "repos/x/git/ref/tags/v9"',
    'git -C "$root" worktree add --quiet --detach "$engine" "$tag"',
    "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # .github/workflows",
    "uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4",
    "uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510 # v3.3.0",
    "draft: true",
    'select(.tag_name == "v9" and .draft == false) | .id',
    `draft=$(printf '%s' "$exact" | jq -r '.[0].draft')`,
    'gh api "repos/x/releases/latest" --jq .tag_name',
    'gh api "repos/x/releases/tags/v9"',
    'echo "Failed to detect latest version. Check https://github.com/$REPO/releases"',
  ]) {
    assert.ok(!createsTag(text), text);
  }
});

test("a release tag is created only by publishing a draft with a per-run token from the release-tags app", () => {
  // Steps that create a tag, but never a v* tag, each with the reason.
  const allowed = [
    {
      file: ".github/workflows/relay-trust.yml",
      command: /gh release create relay-trust --target "\$GITHUB_SHA"/,
      reason: "relay-trust publishes its own relay-trust tag in this repository",
    },
  ];
  const publishers = [];
  for (const file of workflowFiles()) {
    const workflow = read(file);
    for (const [name, job] of jobsOf(workflow)) {
      const steps = stepsOf(job);
      if (/\n    steps:\n/.test(job)) assert.ok(steps.length > 0, `${file} ${name}: steps must be readable`);
      for (const step of steps) {
        if (/uses: softprops\/action-gh-release@/.test(step)) {
          assert.match(step, /\n\s+draft: true\n/, `${file} ${name}: the release action must only create drafts`);
        }
        const scanned = /--repo\b/.test(step)
          ? step
          : allowed.filter((entry) => entry.file === file).reduce((text, entry) => text.replace(entry.command, ""), step);
        if (createsTag(scanned)) publishers.push([file, name, step.split("\n")[0]]);
      }
    }
  }
  assert.deepEqual(
    publishers,
    [
      [".github/workflows/release.yml", "finalize-promotion-release", "name: Publish the verified stable release"],
      [".github/workflows/release.yml", "publish-release", "name: Promote the exact draft release"],
    ],
    "a new step that could create a tag must hold the release-tags token, or be shown not to create a v* tag",
  );
  const scriptsIn = (directory) =>
    fs.readdirSync(path.join(repoRoot, directory), { withFileTypes: true })
      .filter((entry) => entry.isFile() && /\.(?:sh|py|mjs|js)$/.test(entry.name))
      .map((entry) => `${directory}/${entry.name}`);
  const referenced = workflowFiles().flatMap((file) =>
    [...read(file).matchAll(/\b((?:scripts|bench|npm)\/[\w./-]+\.(?:sh|py|mjs|js)|install\.sh)\b/g)].map((match) => match[1]));
  const scripts = [...new Set([...scriptsIn("scripts"), ...scriptsIn("scripts/ci"), ...scriptsIn("npm/release"), ...referenced])]
    .filter((script) => fs.existsSync(path.join(repoRoot, script)));
  for (const script of ["scripts/relay-trust.py", "install.sh", "bench/realworld-audit/run-all.sh"]) {
    assert.ok(scripts.includes(script), `the scan reaches ${script}, which a workflow runs`);
  }
  for (const script of scripts) {
    assert.ok(!createsTag(read(script), { workflow: false }), `${script} must not create a tag`);
  }

  const workflow = read(".github/workflows/release.yml");
  assert.doesNotMatch(workflow.slice(0, workflow.indexOf("\njobs:\n")), /RELEASE_TAGS_/, "no workflow-level env may hold the app");
  assert.equal(
    workflow.match(/secrets\.RELEASE_TAGS_APP_PRIVATE_KEY/g).length,
    2,
    "only the two token steps read the app key",
  );
  for (const [, name, publishName] of publishers) {
    const job = jobsOf(workflow).find(([jobName]) => jobName === name)[1];
    assert.match(job, /^    environment: release$/m, `${name} reads the app key from the release environment`);
    const header = job.slice(0, job.indexOf("\n    steps:\n"));
    assert.doesNotMatch(header, /RELEASE_TAGS_|tag-token/, `${name} must not expose the app to every step`);

    const steps = stepsOf(job);
    const publishIndex = steps.findIndex((step) => step.split("\n")[0] === publishName);
    const mint = steps[publishIndex - 1];
    const publish = steps[publishIndex];
    assert.match(mint, /^name: Create a token for release tags\n/, `${name} mints the token right before it publishes`);
    assert.match(mint, /\n\s+id: tag-token\n/);
    assert.match(mint, /uses: actions\/create-github-app-token@[0-9a-f]{40} #/);
    assert.match(mint, /client-id: \$\{\{ vars\.RELEASE_TAGS_APP_CLIENT_ID \}\}/);
    assert.match(mint, /private-key: \$\{\{ secrets\.RELEASE_TAGS_APP_PRIVATE_KEY \}\}/);
    assert.match(mint, /owner: lpm-dev\n\s+repositories: rust-client\n/);
    assert.match(mint, /permission-contents: write\n/);
    assert.doesNotMatch(mint, /permission-(?!contents)/, "the token needs no other permission");
    assert.doesNotMatch(mint, /skip-token-revoke/, "the token must be revoked when the job ends");

    const condition = (step) => step.match(/\n {8}if: (.*)\n/)?.[1];
    assert.equal(condition(mint), condition(publish), `${name} mints the token only when it publishes`);
    for (const step of [mint, publish]) {
      assert.doesNotMatch(step, /\n {8}if: [|>]/, `${name} keeps its publication condition on one line`);
    }

    assert.match(publish, /\n\s+GH_TOKEN: \$\{\{ github\.token \}\}\n/);
    assert.match(publish, /\n\s+RELEASE_TAGS_TOKEN: \$\{\{ steps\.tag-token\.outputs\.token \}\}\n/);
    assert.equal(publish.match(/RELEASE_TAGS_/g).length, 2, `${name} uses the tag token for one command only`);
    assert.match(
      publish,
      /GH_TOKEN="\$RELEASE_TAGS_TOKEN" gh api --method PATCH "repos\/\$\{GITHUB_REPOSITORY\}\/releases\/\$\{(?:release_id|RELEASE_ID)\}" \\\n\s+-F draft=false/,
      `${name} publishes the draft with the tag token`,
    );
    // The token is in this step's environment, so its script is pinned whole: any change, such as
    // a command that could read the token, needs this test to change with it.
    assert.equal(runOf(publish), publisherScripts[name], `${name}: the publishing script changed`);
    for (const [index, step] of steps.entries()) {
      if (index === publishIndex - 1 || index === publishIndex) continue;
      assert.doesNotMatch(step, /tag-token|RELEASE_TAGS_/, `${step.split("\n")[0]} must not see the tag token`);
    }
  }

  const stable = jobsOf(workflow).find(([name]) => name === "finalize-promotion-release")[1];
  const verify = stepsOf(stable).find((step) => step.startsWith("name: Verify the exact draft\n"));
  assert.ok(verify, "the stable draft is verified in its own step, without the tag token");
  assert.match(verify, /\n\s+id: verify-draft\n/);
  assert.match(verify, /scripts\/ci\/verify-stable-release-signer\.sh/);
  assert.match(verify, /printf 'release_id=%s\\n' "\$release_id" >> "\$GITHUB_OUTPUT"/);
  const publishStable = stepsOf(stable).find((step) => step.startsWith("name: Publish the verified stable release\n"));
  assert.match(publishStable, /\n\s+RELEASE_ID: \$\{\{ steps\.verify-draft\.outputs\.release_id \}\}\n/);

  for (const [name, job] of jobsOf(workflow)) {
    if (publishers.some(([, publisher]) => publisher === name)) continue;
    assert.doesNotMatch(job, /RELEASE_TAGS_|tag-token/, `${name} must not use the release-tags app`);
  }
  for (const file of workflowFiles().filter((file) => !file.endsWith("/release.yml"))) {
    assert.doesNotMatch(read(file), /RELEASE_TAGS_/, `${file} must not use the release-tags app`);
  }
});

test("every SHA256SUMS.txt attestation passes the shipped self-update policy before anything else runs", () => {
  const workflow = read(".github/workflows/release.yml");
  const attestingJobs = jobsOf(workflow).filter(([, job]) =>
    job.includes("uses: actions/attest-build-provenance@"),
  );
  const gatedCommit = { release: "$GITHUB_SHA", "stage-promotion-release": "$SOURCE_SHA" };
  assert.deepEqual(
    attestingJobs.map(([name]) => name),
    Object.keys(gatedCommit),
  );

  for (const [name, job] of attestingJobs) {
    const steps = stepsOf(job);
    const attest = steps.findIndex(step => step.includes("uses: actions/attest-build-provenance@"));
    const gate = steps.findIndex(step => step.includes("scripts/ci/verify-release-signing-policy.sh"));
    assert.ok(gate > attest, `${name} must verify its fresh attestation with the shipped self-update policy`);
    for (const step of steps.slice(attest + 1, gate)) {
      assert.match(
        step,
        /env:\n\s+ATTESTATION_BUNDLE: \$\{\{ steps\.attest\.outputs\.bundle-path \}\}\n\s+run: cp "\$\{ATTESTATION_BUNDLE\}" \S+\/SHA256SUMS\.txt\.sigstore\n/,
        `${name} may only stage the bundle between attesting and verifying it`,
      );
    }

    const manifestDir = steps[attest].match(/subject-path: (\S+)\/SHA256SUMS\.txt\n/)?.[1];
    assert.ok(manifestDir, `${name} must attest a SHA256SUMS.txt`);
    const gateStep = steps[gate];
    assert.match(gateStep, /RELEASE_VERSION: \$\{\{ needs\.release-metadata\.outputs\.version \}\}/);
    const argumentPositions = [
      "scripts/ci/verify-release-signing-policy.sh",
      `${manifestDir}/lpm-linux-x64`,
      '"$RELEASE_VERSION"',
      `${manifestDir}/SHA256SUMS.txt`,
      `${manifestDir}/SHA256SUMS.txt.sigstore`,
      `"${gatedCommit[name]}"`,
    ].map(argument => [argument, gateStep.indexOf(`\n          ${argument}\n`)]);
    for (const [index, [argument, position]] of argumentPositions.entries()) {
      assert.ok(position >= 0, `${name} gate must pass ${argument}`);
      assert.ok(
        index === 0 || position > argumentPositions[index - 1][1],
        `${name} gate must pass ${argument} after ${argumentPositions[index - 1]?.[0]}`,
      );
    }
  }
});

test("a full-mode release is published only while its draft targets the commit the signing-policy gate bound", () => {
  const workflow = read(".github/workflows/release.yml");
  const release = jobSource(workflow, "release", "smoke-standalone-installer");
  assert.match(release, /^\s+target_commitish: \$\{\{ github\.sha \}\}$/m);

  const publish = jobSource(workflow, "publish-release", "publish-npm-platform");
  const targetCheck = publish.indexOf('if [ "$draft_target" != "$GITHUB_SHA" ]; then');
  assert.ok(targetCheck >= 0, "publish-release must compare the draft target with the gated commit");
  assert.match(
    publish,
    /draft_target=\$\(gh api "repos\/\$\{GITHUB_REPOSITORY\}\/releases\/\$\{release_id\}" --jq \.target_commitish\)/,
  );
  assert.ok(
    targetCheck < publish.indexOf("-F draft=false"),
    "the draft target must be checked before the draft is published",
  );
});

test("a promoted stable release passes the shipped self-update policy with its published metadata", () => {
  const workflow = read(".github/workflows/release.yml");
  const finalize = jobSource(workflow, "finalize-promotion-release", "publish-release");
  const steps = stepsOf(finalize);
  const published = steps.findIndex(step => step.startsWith("name: Verify published tag and exact release assets\n"));
  const gate = steps.findIndex(step => step.includes("scripts/ci/verify-release-signing-policy.sh"));
  assert.ok(published >= 0, "finalize-promotion-release must download the published release");
  assert.equal(gate, published + 1, "the published release must be verified right after it is downloaded");

  const gateStep = steps[gate];
  assert.doesNotMatch(gateStep, /^\s+if:/m, "an already-published release must be verified on every run");
  assert.match(gateStep, /set -euo pipefail\n/);
  assert.match(gateStep, /target_commit=\$\(jq -er '\.target_commitish' "\$RUNNER_TEMP\/published-release\.json"\)\n/);
  assert.match(gateStep, /published_at=\$\(jq -er '\.published_at' "\$RUNNER_TEMP\/published-release\.json"\)\n/);
  const argumentPositions = [
    "scripts/ci/verify-release-signing-policy.sh",
    "release-candidate/github-release/lpm-linux-x64",
    '"$RELEASE_VERSION"',
    '"$RUNNER_TEMP/published-release/SHA256SUMS.txt"',
    '"$RUNNER_TEMP/published-release/SHA256SUMS.txt.sigstore"',
    '"$target_commit"',
    '"$published_at"',
  ].map(argument => [argument, gateStep.indexOf(argument)]);
  for (const [index, [argument, position]] of argumentPositions.entries()) {
    assert.ok(position >= 0, `published-release gate must pass ${argument}`);
    assert.ok(
      index === 0 || position > argumentPositions[index - 1][1],
      `published-release gate must pass ${argument} after ${argumentPositions[index - 1]?.[0]}`,
    );
  }
});

test("workflow run scripts never expand template expressions", () => {
  // Expressions are substituted into the script text before the shell
  // parses it, so a dispatch input, an event field or an upstream output
  // could run as code. Scripts read every such value through `env:`.
  const expansions = [];
  for (const file of workflowFiles()) {
    for (const { line, script } of runScripts(read(file))) {
      for (const match of script.matchAll(/\$\{\{[^}]*\}\}/g)) {
        expansions.push(`${file}:${line} ${match[0]}`);
      }
    }
  }
  assert.deepEqual(expansions, []);
});

test("release metadata validates every dispatch input as a whole value before any job reads it", () => {
  const workflow = read(".github/workflows/release.yml");
  const metadata = jobSource(workflow, "release-metadata", "verify");

  assert.match(metadata, /INPUT_SOURCE_RUN_ID: \$\{\{ inputs\.source_run_id \}\}/);
  assert.match(metadata, /source_run_id: \$\{\{ steps\.metadata\.outputs\.source_run_id \}\}/);
  assert.match(metadata, /\[\[ "\$SOURCE_RUN_ID" =~ \^\[1-9\]\[0-9\]\{0,18\}\$ \]\]/);
  assert.match(metadata, /promote \| windows-smoke-only \| npm-publish-only \| wrapper-only\)/);
  assert.match(metadata, /candidate \| full\)/);
  assert.match(metadata, /echo "source_run_id=\$SOURCE_RUN_ID"/);

  // Each input is matched as one whole value, never line by line.
  assert.doesNotMatch(metadata, /printf '%s\\n' "\$(?:VERSION|NPM_NIGHTLY|SOURCE_RUN_ID)" \|\s*grep/);
  assert.match(metadata, /\[\[ "\$VERSION" =~ \$STABLE_VERSION_PATTERN \]\]/);
  assert.match(metadata, /\[\[ "\$VERSION" =~ \$NIGHTLY_VERSION_PATTERN \]\]/);
  assert.match(metadata, /\[\[ "\$NPM_NIGHTLY" =~ \$NIGHTLY_VERSION_PATTERN \]\]/);
  assert.match(metadata, /case "\$MODE" in\n\s+candidate \| promote \| full \| wrapper-only \| windows-smoke-only \| npm-publish-only\) ;;/);

  const outside = workflow.replace(metadata, "");
  assert.doesNotMatch(outside, /inputs\.source_run_id/, "later jobs must read the validated run ID");
});

test("release metadata accepts only whole, valid dispatch inputs when its script runs", {
  skip: process.platform === "win32" && "runs the release metadata script with bash",
}, () => {
  const workflow = read(".github/workflows/release.yml");
  const metadata = jobSource(workflow, "release-metadata", "verify");
  const scripts = runScripts(metadata).filter(({ script }) => script.includes("STABLE_VERSION_PATTERN="));
  assert.equal(scripts.length, 1, "missing the metadata script");
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-metadata-"));
  const script = path.join(directory, "metadata.sh");
  fs.writeFileSync(script, scripts[0].script.replace(/^ {10}/gm, ""));
  const run = (mode, version, sourceRunId, channel = "stable") => {
    const output = path.join(directory, "output");
    fs.rmSync(output, { force: true });
    const result = spawnSync("bash", ["-e", script], {
      encoding: "utf8",
      env: {
        PATH: "/usr/bin:/bin",
        GITHUB_EVENT_NAME: "workflow_dispatch",
        GITHUB_REF: "refs/heads/main",
        GITHUB_OUTPUT: output,
        GITHUB_REPOSITORY: "lpm-dev/rust-client",
        INPUT_CHANNEL: channel,
        INPUT_MODE: mode,
        INPUT_VERSION: version,
        INPUT_SOURCE_RUN_ID: sourceRunId,
      },
    });
    const written = fs.existsSync(output) ? fs.readFileSync(output, "utf8") : "";
    return { status: result.status, written, stderr: result.stdout + result.stderr };
  };
  try {
    const promote = run("promote", "0.88.0", "123");
    assert.equal(promote.status, 0, promote.stderr);
    assert.match(promote.written, /^source_run_id=123$/m);
    assert.match(promote.written, /^tag=v0\.88\.0$/m);
    const recovery = run("npm-publish-only", "0.88.0", "456");
    assert.equal(recovery.status, 0, recovery.stderr);
    assert.match(recovery.written, /^source_run_id=456$/m);
    const nightly = "0.88.0-nightly.20261119.270.abcdef0";
    const nightlyRecovery = run("npm-publish-only", nightly, "789", "nightly");
    assert.equal(nightlyRecovery.status, 0, nightlyRecovery.stderr);
    assert.match(nightlyRecovery.written, /^npm_tag=nightly$/m);
    assert.match(nightlyRecovery.written, new RegExp(`^version=${nightly.replaceAll(".", "\\.")}$`, "m"));

    for (const [mode, version, sourceRunId, channel = "stable"] of [
      ["promote", "0.88.0", "12a3"],
      ["promote", "0.88.0\ntag=v9.9.9", "123"],
      ["promote", "0.88.0", ""],
      ["promote", "0.88.0", "0123"],
      ["promote", "0.88.0", "123\n456"],
      ["candidate", "0.88.0", "123"],
      ["unknown", "0.88.0", "123"],
      ["npm-publish-only", `${"0.88.0-nightly.20261119.270.abcdef0"}\ntag=v9.9.9`, "789", "nightly"],
      ["npm-publish-only", "0.88.0", "789", "nightly"],
      ["promote", "0.88.0-nightly.20261119.270.abcdef0", "789", "nightly"],
      ["promote", "0.88.0", "123", "beta"],
    ]) {
      const refused = run(mode, version, sourceRunId, channel);
      const label = JSON.stringify({ mode, version, sourceRunId, channel });
      assert.notEqual(refused.status, 0, `${label} must be refused`);
      assert.equal(refused.written, "", `${label} must write no outputs`);
    }
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("a published release must be immutable, checked after every publication path", () => {
  const workflow = read(".github/workflows/release.yml");
  const jobs = jobsOf(workflow);
  const entry = jobs.find(([name]) => name === "require-immutable-release");
  assert.ok(entry, "missing require-immutable-release job");
  const [, job] = entry;
  assert.equal(jobs.at(-1)[0], "require-immutable-release", "the check runs after Homebrew, last");
  for (const dependency of ["finalize-promotion-release", "publish-release", "release-metadata", "update-homebrew"]) {
    assert.match(job, new RegExp(`\\n      - ${dependency}\\n`), `must wait for ${dependency}`);
  }
  assert.match(job, /needs\.finalize-promotion-release\.result == 'success' \|\|\s+needs\.publish-release\.result == 'success'/);
  assert.match(job, /permissions:\n\s+contents: read\n/);
  assert.match(job, /RELEASE_TAG: \$\{\{ needs\.release-metadata\.outputs\.tag \}\}/);
  assert.match(job, /releases\/tags\/\$\{RELEASE_TAG\}/);
  assert.match(job, /\.immutable == true/);
  assert.match(job, /exit 1/);
});

test("the installer's security floor admits only releases that can update to main-signed releases", () => {
  const installer = read("install.sh");
  const floor = installer.match(/^MIN_VERSION="v(\d+)\.(\d+)\.(\d+)"$/m);
  assert.ok(floor, "install.sh must set MIN_VERSION to vX.Y.Z");
  const [major, minor, patch] = floor.slice(1).map(Number);
  // 0.85.0 is the first release that follows the releases signed from main
  // and binds a release to its signed source commit.
  assert.ok(
    major > 0 || minor > 85 || (minor === 85 && patch >= 0),
    `MIN_VERSION v${major}.${minor}.${patch} is below v0.85.0`,
  );
  const workspace = read("Cargo.toml").match(/^\[workspace\.package\]\nversion = "(\d+)\.(\d+)\.(\d+)"$/m);
  assert.ok(workspace, "missing workspace version");
  const [wMajor, wMinor, wPatch] = workspace.slice(1).map(Number);
  assert.ok(
    major < wMajor || (major === wMajor && (minor < wMinor || (minor === wMinor && patch <= wPatch))),
    "the floor can't be above the release being built, or every install of it is refused",
  );

  const harness = read("tests/install-sh/run.sh");
  assert.match(harness, new RegExp(`^FIXTURE_VERSION="v${major}\\.${minor}\\.${patch}"$`, "m"));
});

test("every stable release signature check holds the one exact signing identity", () => {
  const workflow = read(".github/workflows/release.yml");
  for (const file of [...workflowFiles(), "install.sh"]) {
    assert.doesNotMatch(read(file), /certificate-identity-regexp/, `${file} must match the exact identity`);
  }
  assert.doesNotMatch(workflow, /cosign verify-blob/, "release.yml checks signatures through the shared script");
  const calls = [...workflow.matchAll(/scripts\/ci\/verify-stable-release-signer\.sh(?: \\)?\n\s+(\S+)(?: \\)?\n\s+(\S+)(?: \\)?\n\s+(\S+)\n/g)];
  assert.equal(calls.length, 5, "four promotion checks and the Homebrew exporter");
  for (const [, manifest, bundle, commit] of calls) {
    assert.match(manifest, /SHA256SUMS\.txt"?$/);
    assert.equal(bundle, manifest.replace(/SHA256SUMS\.txt("?)$/, "SHA256SUMS.txt.sigstore$1"));
    assert.equal(commit, '"$SOURCE_SHA"');
  }
});

test("the stable signer script passes cosign the exact identity and refuses a malformed commit", {
  skip: process.platform === "win32" && "runs the signer script with bash",
}, () => {
  const script = path.join(repoRoot, "scripts/ci/verify-stable-release-signer.sh");
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-cosign-stub-"));
  const argsFile = path.join(bin, "args");
  fs.writeFileSync(path.join(bin, "cosign"), `#!/bin/sh\nprintf '%s\\n' "$@" > "${argsFile}"\n`, { mode: 0o755 });
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` };
  const commit = "ef061b3e90d93f5822b870a844a5b37adc9059d4";
  try {
    const ok = spawnSync("bash", [script, "SHA256SUMS.txt", "SHA256SUMS.txt.sigstore", commit], { env, encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stderr);
    assert.deepEqual(fs.readFileSync(argsFile, "utf8").trimEnd().split("\n"), [
      "verify-blob",
      "--bundle", "SHA256SUMS.txt.sigstore",
      "--certificate-identity", "https://github.com/lpm-dev/rust-client/.github/workflows/release.yml@refs/heads/main",
      "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
      "--certificate-github-workflow-repository", "lpm-dev/rust-client",
      "--certificate-github-workflow-ref", "refs/heads/main",
      "--certificate-github-workflow-sha", commit,
      "--certificate-github-workflow-trigger", "workflow_dispatch",
      "SHA256SUMS.txt",
    ]);

    fs.rmSync(argsFile);
    for (const bad of ["ef061b3", `${commit}\nx`, commit.toUpperCase(), ""]) {
      const refused = spawnSync("bash", [script, "SHA256SUMS.txt", "SHA256SUMS.txt.sigstore", bad], { env, encoding: "utf8" });
      assert.equal(refused.status, 2, `must refuse ${JSON.stringify(bad)}`);
      assert.equal(fs.existsSync(argsFile), false, "cosign must not run for a malformed commit");
    }
  } finally {
    fs.rmSync(bin, { recursive: true, force: true });
  }
});

test("the Homebrew formula takes its checksums from the published release, verified against the promoted commit", () => {
  const workflow = read(".github/workflows/release.yml");
  const job = jobsOf(workflow).find(([name]) => name === "update-homebrew")?.[1];
  assert.ok(job, "missing update-homebrew job");

  assert.doesNotMatch(job, /mode == 'full'/, "stable releases are never built in full mode");
  assert.match(job, /needs\.release-metadata\.outputs\.mode == 'promote' &&/);
  assert.match(job, /SOURCE_SHA: \$\{\{ needs\.prepare-promotion\.outputs\.source_sha \}\}/);
  // An immutable release is read on its own, so a retry works for as long as
  // it exists. A release whose files can still change must be the same bytes
  // as the manifest the promotion verified, kept for a day.
  assert.match(job, /immutable=\$\(jq -r '\.immutable' "\$RUNNER_TEMP\/published-release\.json"\)/);
  assert.match(job, /if \[ "\$immutable" != true \]; then\n[\s\S]*?scripts\/ci\/download-verified-artifact\.sh "\$GITHUB_REPOSITORY" "\$ARTIFACT_ID" "\$ARTIFACT_DIGEST" promotion-github-release\n\s+cmp promotion-github-release\/SHA256SUMS\.txt "\$published\/SHA256SUMS\.txt"\n\s+fi\n/);
  assert.match(job, /ARTIFACT_ID: \$\{\{ needs\.stage-promotion-release\.outputs\.artifact_id \}\}/);
  assert.match(job, /permissions:\n\s+actions: read\n\s+contents: read\n/);
  assert.match(job, /\[ "\$target_commit" != "\$SOURCE_SHA" \]/);
  assert.match(job, /--pattern SHA256SUMS\.txt --pattern SHA256SUMS\.txt\.sigstore --pattern lpm-linux-x64/);
  assert.match(job, /grep -E '\^\[0-9a-f\]\{64\}  lpm-linux-x64\$' SHA256SUMS\.txt \| sha256sum --check --strict/);
  assert.doesNotMatch(job, /releases\/download/, "the published release is read through the API, not by URL");

  const order = [
    "verify-stable-release-signer.sh",
    "sha256sum --check --strict",
    "verify-release-signing-policy.sh",
    "export_manifest_hash lpm-darwin-arm64.zip",
    "Create a token for the Homebrew tap",
  ];
  const positions = order.map((needle) => job.indexOf(needle));
  assert.ok(positions.every((position) => position !== -1), JSON.stringify(positions));
  assert.deepEqual([...positions].sort((a, b) => a - b), positions, "checks run before the checksums are exported and dispatched");
});

test("every release job that holds a signing secret or an OIDC token runs in a protected environment", () => {
  const workflow = read(".github/workflows/release.yml");
  const environments = {};
  for (const [name, job] of jobsOf(workflow)) {
    const holdsCredentials = /\$\{\{ secrets\.(?!GITHUB_TOKEN)/.test(job) || /^\s+id-token: write$/m.test(job);
    if (!holdsCredentials || /^\s+uses: \.\/\.github\/workflows\//m.test(job)) continue;
    environments[name] = job.match(/^    environment: (\S+)$/m)?.[1];
  }
  assert.deepEqual(environments, {
    "sign-macos": "release",
    "notarize-macos": "release",
    "sign-windows": "windows-signing",
    release: "release",
    "stage-promotion-release": "release",
    "finalize-promotion-release": "release",
    "publish-release": "release",
    "publish-promotion-platform": "release",
    "publish-npm-platform": "release",
    "publish-npm-wrapper": "release",
    "update-homebrew": "release",
  });

  // A called workflow's job reads environment secrets only when it names
  // the environment, and the caller's copies are optional so the call
  // still works once the repository-level secrets are gone.
  const preflight = read(".github/workflows/release-preflight.yml");
  const preflightEnvironments = {};
  for (const [name, job] of jobsOf(preflight)) {
    if (/\$\{\{ secrets\.(?!GITHUB_TOKEN)/.test(job) || /^\s+id-token: write$/m.test(job)) {
      preflightEnvironments[name] = job.match(/^    environment: (\S+)$/m)?.[1];
    }
  }
  assert.deepEqual(preflightEnvironments, { "macos-signing": "release" });
  assert.doesNotMatch(preflight, /required: true/);
});

test("signing and notarization require immutable IDs from the jobs that uploaded their inputs", () => {
  const jobs = new Map(jobsOf(read(".github/workflows/release.yml")));
  for (const [source, consumer] of [["build", "sign-macos"], ["sign-macos", "notarize-macos"]]) {
    for (const arch of ["x64", "arm64"]) {
      assert.ok(jobs.get(source).includes(`lpm-darwin-${arch}: `));
    }
    assert.ok(jobs.get(consumer).includes(`needs.${source}.outputs[matrix.binary]`));
    assert.match(jobs.get(consumer), /download-run-artifact\.sh .* "\$ARTIFACT_ID"/);
  }
  assert.match(jobs.get("sign-windows"), /artifact-ids: \$\{\{ needs.build-windows.outputs.x64 \}\},\$\{\{ needs.build-windows.outputs.arm64 \}\}/);
  assert.doesNotMatch(jobs.get("sign-windows"), /pattern: unsigned/);
});

test("PGO training applies thin LTO only to the CLI executable on every release platform", () => {
  const workflow = read(".github/workflows/release.yml");
  const training = runScripts(workflow).filter(({ script }) => script.includes("-Cprofile-generate="));
  assert.equal(training.length, 4);
  for (const { script, line } of training) {
    const commands = script.replaceAll(/\\\n +/g, " ").split("\n").filter((command) => command.includes("-Clto="));
    assert.equal(commands.length, 1, `expected one LTO override in the step at line ${line}`);
    assert.match(commands[0], /cargo .*rustc .*--bin lpm-rs .*-- -Clto=thin(?: |$)/);
  }
  const local = read("scripts/pgo-build.sh");
  assert.doesNotMatch(local, /-Cprofile-generate=.*-Clto=/);
  assert.match(local, /cargo rustc .* -- -Clto="\$PASS1_LTO"/);
});
