#!/usr/bin/env bash
# Two-pass Profile-Guided Optimization (PGO) build for `lpm-rs`, with optional
# macOS temporal `-order_file` (default on macOS).
#
#   1. Instrumented build with thin LTO on the CLI executable.
#   2. Offline hermetic training via `scripts/release/pgo-train.mjs` (startup, cold,
#      fresh-warm, ci-warm, ci-cold, up-to-date, workspace monorepo + catalogs, run).
#   3. Merge `.profraw` -> `.profdata` using the active toolchain's `llvm-profdata`.
#   4. Optimized release build (`-Cprofile-use`) with full LTO from `[profile.release]`.
#
# Prereqs:
#   rustup component add llvm-tools
#   node (v18+)
#
# Usage:
#   ./scripts/pgo-build.sh
#   OUT_DIR=/tmp/lpm-pgo ./scripts/pgo-build.sh
#   TARGET=aarch64-apple-darwin OUT_DIR=/tmp/lpm-pgo ./scripts/pgo-build.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [[ -n "${OUT_DIR:-}" ]]; then
	mkdir -p "$OUT_DIR"
	OUT_DIR="$(cd "$OUT_DIR" && pwd)"
else
	OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lpm-pgo.XXXXXX")"
fi

if [[ "$OUT_DIR" =~ [[:space:]] ]]; then
	echo "error: OUT_DIR must not contain whitespace (RUSTFLAGS splits on spaces): $OUT_DIR" >&2
	exit 1
fi

TARGET="${TARGET:-}"
FEATURES="${FEATURES:-}"
EXTRA_RUSTFLAGS="${RUSTFLAGS:-}"
PASS1_LTO="${PGO_PASS1_LTO:-thin}"
ENABLE_MACOS_ORDER="${ENABLE_MACOS_ORDER:-1}"
ENABLE_LINUX_ORDER="${ENABLE_LINUX_ORDER:-1}"
if [[ -n "${ENABLE_BOLT:-}" && "${ENABLE_BOLT}" != "0" ]]; then
	echo "error: BOLT support has been removed; unset ENABLE_BOLT" >&2
	exit 1
fi
PROFRAW_DIR="$OUT_DIR/pgo-profraw"
PROFDATA_DIR="$OUT_DIR/pgo-profdata"
PROFDATA="$PROFDATA_DIR/merged.profdata"
RAW_ORDER="$PROFDATA_DIR/lpm-raw.order"
LINUX_ORDER="$PROFDATA_DIR/lpm-linux.order"

SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
LLVM_PROFDATA="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/llvm-profdata"
if [[ ! -x "$LLVM_PROFDATA" && -x "${LLVM_PROFDATA}.exe" ]]; then
	LLVM_PROFDATA="${LLVM_PROFDATA}.exe"
fi
if [[ ! -x "$LLVM_PROFDATA" ]]; then
	echo "error: llvm-profdata not found at $LLVM_PROFDATA" >&2
	echo "Install it with: rustup component add llvm-tools" >&2
	exit 1
fi

command -v node >/dev/null || {
	echo "error: node is required to run scripts/release/pgo-train.mjs" >&2
	exit 1
}

rm -rf "$PROFRAW_DIR" "$PROFDATA_DIR"
mkdir -p "$PROFRAW_DIR" "$PROFDATA_DIR"

CARGO_ARGS=(--locked --release -p lpm-cli --bin lpm-rs)
if [[ -n "$TARGET" ]]; then
	CARGO_ARGS+=(--target "$TARGET")
	BIN_REL="$TARGET/release/lpm-rs"
else
	BIN_REL="release/lpm-rs"
fi
if [[ -n "$FEATURES" ]]; then
	CARGO_ARGS+=(--features "$FEATURES")
fi

# Pass 1 uses its own target directory so profile-generate object artifacts
# never collide with Pass 2's profile-use cache.
PASS1_TARGET_DIR="$OUT_DIR/pass1-target"
PASS2_TARGET_DIR="$OUT_DIR/pass2-target"
BUILD_PROFRAW_DIR="$OUT_DIR/build-profraw"
rm -rf "$BUILD_PROFRAW_DIR"
mkdir -p "$BUILD_PROFRAW_DIR"

EFFECTIVE_TARGET="${TARGET:-$HOST_TRIPLE}"
USE_MACOS_ORDER=0
USE_LINUX_ORDER=0
GCC_LD_DIR="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/gcc-ld"
if [[ "$ENABLE_MACOS_ORDER" == "1" && "$EFFECTIVE_TARGET" == *-apple-darwin ]]; then
	USE_MACOS_ORDER=1
elif [[ "$ENABLE_LINUX_ORDER" == "1" && "$EFFECTIVE_TARGET" == *-linux-* && -x "$GCC_LD_DIR/ld.lld" ]]; then
	USE_LINUX_ORDER=1
fi

# A Cargo profile override changes crate hashes between passes. A global rustc
# LTO flag breaks dependencies that emit both a Rust library and a cdylib.
PASS1_RUSTFLAGS="${EXTRA_RUSTFLAGS:+$EXTRA_RUSTFLAGS }-Cprofile-generate=$PROFRAW_DIR"
if [[ "$USE_MACOS_ORDER" -eq 1 || "$USE_LINUX_ORDER" -eq 1 ]]; then
	PASS1_RUSTFLAGS="$PASS1_RUSTFLAGS -Cllvm-args=-pgo-temporal-instrumentation"
fi
if [[ "$USE_LINUX_ORDER" -eq 1 ]]; then
	PASS1_RUSTFLAGS="$PASS1_RUSTFLAGS -C link-arg=-B$GCC_LD_DIR -C link-arg=-fuse-ld=lld"
elif [[ "$EFFECTIVE_TARGET" == aarch64-*linux* ]]; then
	# Instrumented pass-1 `.text` can exceed AArch64's 128 MiB BL branch range
	# under GNU ld.bfd without explicit stub-group placement.
	PASS1_RUSTFLAGS="$PASS1_RUSTFLAGS -C link-arg=-Wl,--stub-group-size=67108864"
fi

echo "▶ pass 1: instrumented build (lto=$PASS1_LTO on the CLI)"
# Direct proc-macro and build.rs profile writes away from $PROFRAW_DIR so
# build-time helpers neither pollute the training profile nor collide.
CARGO_TARGET_DIR="$PASS1_TARGET_DIR" \
	LLVM_PROFILE_FILE="$BUILD_PROFRAW_DIR/build-%p-%m.profraw" \
	RUSTFLAGS="$PASS1_RUSTFLAGS" \
	cargo rustc "${CARGO_ARGS[@]}" -- -Clto="$PASS1_LTO"
rm -rf "$BUILD_PROFRAW_DIR"

INSTRUMENTED_BIN="$PASS1_TARGET_DIR/$BIN_REL"
if [[ ! -x "$INSTRUMENTED_BIN" && -x "${INSTRUMENTED_BIN}.exe" ]]; then
	INSTRUMENTED_BIN="${INSTRUMENTED_BIN}.exe"
fi
if [[ ! -x "$INSTRUMENTED_BIN" ]]; then
	echo "error: instrumented binary missing at $INSTRUMENTED_BIN" >&2
	exit 1
fi

echo "▶ pass 2: offline training workload"
node "$REPO_ROOT/scripts/release/pgo-train.mjs" \
	--lpm-bin "$INSTRUMENTED_BIN" \
	--profraw-dir "$PROFRAW_DIR"

echo "▶ pass 3: merge .profraw -> .profdata"
MERGE_ARGS=(merge -o "$PROFDATA")
if [[ "$USE_MACOS_ORDER" -eq 1 || "$USE_LINUX_ORDER" -eq 1 ]]; then
	MERGE_ARGS+=(--temporal-profile-max-trace-length=100000)
fi
"$LLVM_PROFDATA" "${MERGE_ARGS[@]}" "$PROFRAW_DIR"/*.profraw
PROFDATA_SIZE=$(wc -c < "$PROFDATA" | tr -d ' ')
echo "  merged profile: $PROFDATA ($PROFDATA_SIZE bytes)"

if [[ "$USE_MACOS_ORDER" -eq 1 ]]; then
	echo "▶ pass 3b: generate macOS temporal function order"
	"$LLVM_PROFDATA" order --output="$RAW_ORDER" "$PROFDATA"
elif [[ "$USE_LINUX_ORDER" -eq 1 ]]; then
	echo "▶ pass 3b: generate Linux temporal function order"
	"$LLVM_PROFDATA" order --output="$LINUX_ORDER" "$PROFDATA"
fi

echo "▶ pass 4: PGO release build (full LTO)"
PASS2_RUSTFLAGS="${EXTRA_RUSTFLAGS:+$EXTRA_RUSTFLAGS }-Cprofile-use=$PROFDATA"
if [[ "$USE_LINUX_ORDER" -eq 1 ]]; then
	PASS2_RUSTFLAGS="$PASS2_RUSTFLAGS -C link-arg=-B$GCC_LD_DIR -C link-arg=-fuse-ld=lld -C link-arg=-Wl,--icf=safe -C link-arg=-Wl,--symbol-ordering-file=$LINUX_ORDER -C link-arg=-Wl,--no-warn-symbol-ordering"
fi
PASS2_ENV=(CARGO_TARGET_DIR="$PASS2_TARGET_DIR")
if [[ "$USE_MACOS_ORDER" -eq 1 ]]; then
	TRIPLE_UPPER="$(printf '%s' "$EFFECTIVE_TARGET" | tr '[:lower:]-' '[:upper:]_')"
	PASS2_ENV+=(
		"CARGO_TARGET_${TRIPLE_UPPER}_LINKER=$REPO_ROOT/scripts/release/macos-order-linker.mjs"
		"LPM_MACOS_RAW_ORDER_FILE=$RAW_ORDER"
	)
fi
env ${PASS2_ENV[@]+"${PASS2_ENV[@]}"} RUSTFLAGS="$PASS2_RUSTFLAGS" cargo build "${CARGO_ARGS[@]}"

FINAL_BIN="$PASS2_TARGET_DIR/$BIN_REL"
if [[ ! -x "$FINAL_BIN" && -x "${FINAL_BIN}.exe" ]]; then
	FINAL_BIN="${FINAL_BIN}.exe"
fi
if [[ ! -x "$FINAL_BIN" ]]; then
	echo "error: Pass 2 binary missing at $FINAL_BIN" >&2
	exit 1
fi
if [[ "$EFFECTIVE_TARGET" == *-apple-darwin ]]; then
	bash "$REPO_ROOT/scripts/ci/check-macos-ui-frameworks.sh" "$FINAL_BIN"
fi

mkdir -p "$OUT_DIR/release"
OUT_BIN="$OUT_DIR/release/$(basename "$FINAL_BIN")"
cp "$FINAL_BIN" "$OUT_BIN"
BINARY_SIZE=$(wc -c < "$OUT_BIN" | tr -d ' ')

echo
echo "✓ PGO build complete: $OUT_BIN ($BINARY_SIZE bytes)"
echo "  profile: $PROFDATA"
