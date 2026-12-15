#!/usr/bin/env bash
# Post-link LLVM BOLT optimization for Linux ELF release binaries.
#
# Requires an unstripped PIE ELF binary linked with `-Wl,--emit-relocs`,
# LLVM BOLT (`llvm-bolt-20` + `merge-fdata-20`), `llvm-strip` from the active
# Rust toolchain (`llvm-tools` component), and Node.js (or Docker when
# `--train-docker-image` is set) for offline training.
#
# Usage:
#   bash scripts/release/bolt-optimize.sh --input <unstripped-bin> --output <out-bin>
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INPUT=""
OUTPUT=""
WORK_DIR=""
TRAIN_SCRIPT="$REPO_ROOT/scripts/release/pgo-train.mjs"
TRAIN_DOCKER_IMAGE=""
SKIP_SMOKE=0
SKIP_HARDENING_CHECK=0

fail() {
	echo "ERROR: $*" >&2
	exit 1
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--input)
			[[ $# -ge 2 ]] || fail "--input requires a path"
			INPUT="$2"
			shift 2
			;;
		--output)
			[[ $# -ge 2 ]] || fail "--output requires a path"
			OUTPUT="$2"
			shift 2
			;;
		--work-dir)
			[[ $# -ge 2 ]] || fail "--work-dir requires a path"
			WORK_DIR="$2"
			shift 2
			;;
		--train-script)
			[[ $# -ge 2 ]] || fail "--train-script requires a path"
			TRAIN_SCRIPT="$2"
			shift 2
			;;
		--train-docker-image)
			[[ $# -ge 2 ]] || fail "--train-docker-image requires an image reference"
			TRAIN_DOCKER_IMAGE="$2"
			shift 2
			;;
		--skip-smoke)
			SKIP_SMOKE=1
			shift
			;;
		--skip-hardening-check)
			SKIP_HARDENING_CHECK=1
			shift
			;;
		-h|--help)
			echo "Usage: $0 --input <unstripped-relocs-bin> --output <out-bin> [--work-dir <dir>] [--train-docker-image <image>] [--skip-smoke] [--skip-hardening-check]"
			exit 0
			;;
		*)
			fail "unknown argument: $1"
			;;
	esac
done

[[ -n "$INPUT" ]] || fail "--input is required"
[[ -n "$OUTPUT" ]] || fail "--output is required"
[[ -f "$INPUT" ]] || fail "--input does not exist: $INPUT"
[[ -f "$TRAIN_SCRIPT" ]] || fail "--train-script does not exist: $TRAIN_SCRIPT"

resolve_tool() {
	local override="$1"
	shift
	if [[ -n "$override" ]]; then
		command -v "$override" >/dev/null || fail "tool not found: $override"
		echo "$override"
		return 0
	fi
	for candidate in "$@"; do
		if command -v "$candidate" >/dev/null; then
			echo "$candidate"
			return 0
		fi
	done
	fail "none of ($*) found in PATH"
}

resolve_realpath() {
	local target="$1"
	if command -v realpath >/dev/null; then
		realpath "$target"
	elif readlink -f "$target" >/dev/null 2>&1; then
		readlink -f "$target"
	else
		node -e 'console.log(require("node:fs").realpathSync(process.argv[1]))' "$target"
	fi
}

check_elf_hardening() {
	local bin="$1"
	if [[ "$SKIP_HARDENING_CHECK" -eq 1 ]]; then
		return 0
	fi
	if ! command -v readelf >/dev/null; then
		return 0
	fi
	# Only enforce ELF checks on actual ELF binaries (non-ELF mock scripts in tests are skipped).
	local magic
	magic="$(LC_ALL=C od -An -tx1 -N4 "$bin" 2>/dev/null | tr -d ' \n' || true)"
	if [[ "$magic" != "7f454c46" ]]; then
		return 0
	fi

	local phdrs dynamic
	phdrs="$(readelf -lW "$bin")"
	dynamic="$(readelf -dW "$bin")"

	if ! printf '%s\n' "$phdrs" | awk '$1 == "GNU_RELRO" { found = 1 } END { exit(found ? 0 : 1) }'; then
		fail "BOLT output missing GNU_RELRO program header: $bin"
	fi
	if ! printf '%s\n' "$dynamic" | grep -Eq '\(BIND_NOW\)|\(FLAGS\).*BIND_NOW|\(FLAGS_1\).*\bNOW\b'; then
		fail "BOLT output missing BIND_NOW dynamic flag: $bin"
	fi
	if ! printf '%s\n' "$phdrs" | awk '$1 == "GNU_STACK" && index($0, "RWE") == 0 && index($0, " E ") == 0 { found = 1 } END { exit(found ? 0 : 1) }'; then
		fail "BOLT output missing non-executable GNU_STACK header: $bin"
	fi
	if printf '%s\n' "$phdrs" | awk '$1 == "LOAD" && index($0, "RWE") > 0 { found = 1 } END { exit(found ? 0 : 1) }'; then
		fail "BOLT output contains writable+executable (RWE) LOAD segment: $bin"
	fi
}

LLVM_BOLT="$(resolve_tool "${LLVM_BOLT:-}" llvm-bolt-20 llvm-bolt-19 llvm-bolt)"
MERGE_FDATA="$(resolve_tool "${MERGE_FDATA:-}" merge-fdata-20 merge-fdata-19 merge-fdata)"
if [[ -n "$TRAIN_DOCKER_IMAGE" ]]; then
	DOCKER_BIN="$(resolve_tool "${DOCKER_BIN:-}" docker)"
else
	NODE_BIN="$(resolve_tool "${NODE_BIN:-}" node)"
fi

# Never run GNU `strip` on a BOLT-rewritten ELF binary: GNU binutils rejects
# BOLT's rewritten LOAD segment layout for `.eh_frame_hdr`. Always strip via
# `llvm-strip` from the active Rust toolchain (or an explicit LLVM_STRIP).
if [[ -n "${LLVM_STRIP:-}" ]]; then
	command -v "$LLVM_STRIP" >/dev/null || fail "LLVM_STRIP not found: $LLVM_STRIP"
else
	SYSROOT="$(rustc --print sysroot)"
	HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
	LLVM_STRIP="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/llvm-strip"
	[[ -x "$LLVM_STRIP" ]] || fail "llvm-strip not found at $LLVM_STRIP (install rustup component llvm-tools)"
fi

CLEANUP_WORK=0
if [[ -z "$WORK_DIR" ]]; then
	WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lpm-bolt.XXXXXX")"
	CLEANUP_WORK=1
else
	mkdir -p "$WORK_DIR"
fi
# Canonicalize WORK_DIR so --instrumentation-file baked into the binary is
# always absolute regardless of child working directories during training.
WORK_DIR="$(cd "$WORK_DIR" && pwd)"

cleanup() {
	if [[ "$CLEANUP_WORK" -eq 1 ]]; then
		rm -rf "$WORK_DIR"
	fi
}
trap cleanup EXIT

FDATA_DIR="$WORK_DIR/fdata"
TRAIN_WORK_DIR="$WORK_DIR/train-work"
INST_BIN="$WORK_DIR/lpm-bolt-inst"
MERGED_FDATA="$WORK_DIR/merged.fdata"
STAGED_OUT="$WORK_DIR/lpm-bolt-out"

rm -rf "$FDATA_DIR" "$TRAIN_WORK_DIR" "$INST_BIN" "$MERGED_FDATA" "$STAGED_OUT"
mkdir -p "$FDATA_DIR" "$TRAIN_WORK_DIR"

BOLT_PATH="$(command -v "$LLVM_BOLT")"
REAL_BOLT_PATH="$(resolve_realpath "$BOLT_PATH")"
BOLT_RT_CANDIDATE="$(dirname "$REAL_BOLT_PATH")/../lib/libbolt_rt_instr.a"
BOLT_INSTR_ARGS=(--instrument --instrumentation-file-append-pid)
if [[ -f "$BOLT_RT_CANDIDATE" ]]; then
	BOLT_RT_REAL="$(resolve_realpath "$BOLT_RT_CANDIDATE")"
	BOLT_INSTR_ARGS+=("--runtime-instrumentation-lib=$BOLT_RT_REAL")
fi

if [[ -n "$TRAIN_DOCKER_IMAGE" ]]; then
	INSTR_FDATA_PATH="/work/fdata/lpm.fdata"
else
	INSTR_FDATA_PATH="$FDATA_DIR/lpm.fdata"
fi

echo "▶ BOLT step 1: instrument ($LLVM_BOLT)"
"$LLVM_BOLT" "$INPUT" \
	"${BOLT_INSTR_ARGS[@]}" \
	--instrumentation-file="$INSTR_FDATA_PATH" \
	-o "$INST_BIN"

echo "▶ BOLT step 2: offline training ($TRAIN_SCRIPT)"
if [[ -n "$TRAIN_DOCKER_IMAGE" ]]; then
	TRAIN_SCRIPT_DIR="$(cd "$(dirname "$TRAIN_SCRIPT")" && pwd)"
	TRAIN_SCRIPT_BASE="$(basename "$TRAIN_SCRIPT")"
	"$DOCKER_BIN" run --rm --network none \
		--user "$(id -u):$(id -g)" \
		--mount "type=bind,source=$TRAIN_SCRIPT_DIR,target=/scripts,readonly" \
		--mount "type=bind,source=$WORK_DIR,target=/work" \
		"$TRAIN_DOCKER_IMAGE" \
		node "/scripts/$TRAIN_SCRIPT_BASE" \
			--lpm-bin "/work/$(basename "$INST_BIN")" \
			--bolt-fdata-dir /work/fdata \
			--work-dir /work/train-work
else
	"$NODE_BIN" "$TRAIN_SCRIPT" \
		--lpm-bin "$INST_BIN" \
		--bolt-fdata-dir "$FDATA_DIR" \
		--work-dir "$TRAIN_WORK_DIR"
fi

shopt -s nullglob
FDATA_FILES=("$FDATA_DIR"/*.fdata)
shopt -u nullglob
[[ ${#FDATA_FILES[@]} -gt 0 ]] || fail "no .fdata files produced in $FDATA_DIR"

echo "▶ BOLT step 3: merge ${#FDATA_FILES[@]} .fdata file(s) ($MERGE_FDATA)"
"$MERGE_FDATA" "${FDATA_FILES[@]}" -o "$MERGED_FDATA"

echo "▶ BOLT step 4: optimize (-lite=1, ext-tsp, cdsort, split-functions, icf=safe)"
"$LLVM_BOLT" "$INPUT" \
	-data="$MERGED_FDATA" \
	-o "$STAGED_OUT" \
	-lite=1 \
	-reorder-blocks=ext-tsp \
	-reorder-functions=cdsort \
	-split-functions \
	-icf=safe

echo "▶ BOLT step 5: strip symbols ($LLVM_STRIP --strip-all)"
"$LLVM_STRIP" --strip-all "$STAGED_OUT"
chmod +x "$STAGED_OUT"
check_elf_hardening "$STAGED_OUT"

if [[ "$SKIP_SMOKE" -eq 0 ]]; then
	echo "▶ BOLT step 6: smoke-check optimized binary"
	"$STAGED_OUT" --version
fi

mkdir -p "$(dirname "$OUTPUT")"
mv -f "$STAGED_OUT" "$OUTPUT"
OUT_BYTES="$(wc -c < "$OUTPUT" | tr -d ' ')"
echo "✓ BOLT optimization complete: $OUTPUT ($OUT_BYTES bytes)"
