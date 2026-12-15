#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/release/bolt-optimize.sh"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lpm-bolt-test.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

LOG_FILE="$TMP_DIR/calls.log"
LLVM_ROOT="$TMP_DIR/fake-llvm"
FAKE_BIN="$TMP_DIR/bin"
mkdir -p "$LLVM_ROOT/bin" "$LLVM_ROOT/lib" "$FAKE_BIN"
touch "$LLVM_ROOT/lib/libbolt_rt_instr.a"

cat >"$LLVM_ROOT/bin/llvm-bolt" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "BOLT \$*" >> "$LOG_FILE"
out=""
prev=""
for arg in "\$@"; do
  if [[ "\$prev" == "-o" ]]; then
    out="\$arg"
  fi
  prev="\$arg"
done
printf '#!/usr/bin/env bash\necho "lpm 0.90.0"\n' > "\$out"
chmod +x "\$out"
EOF
chmod +x "$LLVM_ROOT/bin/llvm-bolt"
ln -s "$LLVM_ROOT/bin/llvm-bolt" "$FAKE_BIN/llvm-bolt-20"

cat >"$FAKE_BIN/fake-merge" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "MERGE \$*" >> "$LOG_FILE"
out=""
prev=""
for arg in "\$@"; do
  if [[ "\$prev" == "-o" ]]; then
    out="\$arg"
  fi
  prev="\$arg"
done
echo "merged-fdata" > "\$out"
EOF

cat >"$FAKE_BIN/fake-llvm-strip" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "LLVM_STRIP \$*" >> "$LOG_FILE"
EOF

cat >"$TMP_DIR/fake-train.mjs" <<EOF
import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync("$LOG_FILE", 'TRAIN ' + process.argv.slice(2).join(' ') + '\n');
const idx = process.argv.indexOf('--bolt-fdata-dir');
if (idx === -1 || !process.argv[idx + 1]) {
  process.exit(2);
}
const dir = process.argv[idx + 1];
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, 'lpm.fdata.123.fdata'), '1 main 0 1\n');
EOF

cat >"$TMP_DIR/empty-train.mjs" <<'EOF'
// Intentionally writes no .fdata files to verify fail-closed handling.
EOF

cat >"$FAKE_BIN/fake-docker" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "DOCKER \$*" >> "$LOG_FILE"
work_src=""
for arg in "\$@"; do
  if [[ "\$arg" == type=bind,source=*,target=/work ]]; then
    work_src="\${arg#type=bind,source=}"
    work_src="\${work_src%,target=/work}"
  fi
done
mkdir -p "\$work_src/fdata"
echo "1 main 0 1" > "\$work_src/fdata/lpm.fdata.456.fdata"
EOF

chmod +x "$FAKE_BIN/fake-merge" "$FAKE_BIN/fake-llvm-strip" "$FAKE_BIN/fake-docker"

INPUT_BIN="$TMP_DIR/input-bin"
OUTPUT_BIN="$TMP_DIR/out/lpm-rs"
printf '#!/usr/bin/env bash\necho "lpm 0.90.0"\n' >"$INPUT_BIN"
chmod +x "$INPUT_BIN"

# 1. Host mode with relative --work-dir and symlinked llvm-bolt-20.
(
	cd "$TMP_DIR"
	LLVM_BOLT="$FAKE_BIN/llvm-bolt-20" \
		MERGE_FDATA="$FAKE_BIN/fake-merge" \
		LLVM_STRIP="$FAKE_BIN/fake-llvm-strip" \
		bash "$SCRIPT" \
		--input "$INPUT_BIN" \
		--output "$OUTPUT_BIN" \
		--work-dir "rel-work" \
		--train-script "$TMP_DIR/fake-train.mjs"
)

test -x "$OUTPUT_BIN"
grep -q -- '--instrument' "$LOG_FILE"
grep -q -- '--runtime-instrumentation-lib=.*lib/libbolt_rt_instr.a' "$LOG_FILE"
grep -q -- '--instrumentation-file=/.*rel-work/fdata/lpm.fdata' "$LOG_FILE"
grep -q -- '-lite=1' "$LOG_FILE"
grep -q -- '-reorder-blocks=ext-tsp' "$LOG_FILE"
grep -q -- '-reorder-functions=cdsort' "$LOG_FILE"
grep -q -- '-split-functions' "$LOG_FILE"
grep -q -- '-icf=safe' "$LOG_FILE"
if grep -q -- '-icf=all' "$LOG_FILE"; then
	echo "unexpected -icf=all in BOLT invocation" >&2
	exit 1
fi
grep -q -- '^MERGE ' "$LOG_FILE"
grep -q -- '^LLVM_STRIP --strip-all ' "$LOG_FILE"

# Assert exact step ordering: instrument -> train -> merge -> optimize -> strip.
ORDER="$(awk '{ print $1 }' "$LOG_FILE" | tr '\n' ',')"
if [[ "$ORDER" != "BOLT,TRAIN,MERGE,BOLT,LLVM_STRIP," ]]; then
	echo "unexpected step order: $ORDER" >&2
	cat "$LOG_FILE" >&2
	exit 1
fi

# 2. Docker-sandboxed training mode (--network none + /work/fdata instrumentation path).
: >"$LOG_FILE"
LLVM_BOLT="$FAKE_BIN/llvm-bolt-20" \
	MERGE_FDATA="$FAKE_BIN/fake-merge" \
	LLVM_STRIP="$FAKE_BIN/fake-llvm-strip" \
	DOCKER_BIN="$FAKE_BIN/fake-docker" \
	bash "$SCRIPT" \
	--input "$INPUT_BIN" \
	--output "$TMP_DIR/out/lpm-rs-docker" \
	--train-script "$TMP_DIR/fake-train.mjs" \
	--train-docker-image "node:22-bookworm-slim@sha256:0000" \
	--skip-smoke

grep -q -- '--instrumentation-file=/work/fdata/lpm.fdata' "$LOG_FILE"
grep -q -- '^DOCKER run --rm --network none ' "$LOG_FILE"

# 3. Missing .fdata must fail closed.
if LLVM_BOLT="$FAKE_BIN/llvm-bolt-20" \
	MERGE_FDATA="$FAKE_BIN/fake-merge" \
	LLVM_STRIP="$FAKE_BIN/fake-llvm-strip" \
	bash "$SCRIPT" \
	--input "$INPUT_BIN" \
	--output "$TMP_DIR/out/lpm-rs-empty" \
	--train-script "$TMP_DIR/empty-train.mjs" 2>/dev/null; then
	echo "expected missing .fdata files to fail" >&2
	exit 1
fi

# 4. Missing required --input must fail.
if bash "$SCRIPT" --output "$OUTPUT_BIN" 2>/dev/null; then
	echo "expected missing --input to fail" >&2
	exit 1
fi

echo "test-bolt-optimize.sh passed"
