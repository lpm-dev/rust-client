#!/usr/bin/env bash
# Regression test verifying that two-pass PGO keeps Cargo `-C metadata` hashes
# identical between Pass 1 (`-Clto=thin` on the binary) and Pass 2 (`-Cstrip=none`
# in RUSTFLAGS) with `[profile.release]` unchanged.
set -euo pipefail

SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
LLVM_PROFDATA="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/llvm-profdata"
if [[ ! -x "$LLVM_PROFDATA" && -x "${LLVM_PROFDATA}.exe" ]]; then
	LLVM_PROFDATA="${LLVM_PROFDATA}.exe"
fi
if [[ ! -x "$LLVM_PROFDATA" ]]; then
	echo "error: llvm-profdata not found at $LLVM_PROFDATA (install llvm-tools component)" >&2
	exit 1
fi
# Pin the active repo toolchain so running cargo inside $TMP_DIR (outside
# rust-toolchain.toml) uses the exact same LLVM profile version as $LLVM_PROFDATA.
export PATH="$SYSROOT/bin:$PATH"
export RUSTC="$SYSROOT/bin/rustc"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lpm-pgo-match.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

WS_DIR="$TMP_DIR/ws"
PROFRAW_DIR="$TMP_DIR/profraw"
BUILD_PROFRAW_DIR="$TMP_DIR/build-profraw"
PROFDATA="$TMP_DIR/merged.profdata"
mkdir -p "$WS_DIR/dep/src" "$WS_DIR/app/src" "$PROFRAW_DIR" "$BUILD_PROFRAW_DIR"

cat >"$WS_DIR/Cargo.toml" <<'EOF'
[workspace]
resolver = "2"
members = ["dep", "app"]

[profile.release]
lto = "fat"
codegen-units = 1
strip = "symbols"
EOF

cat >"$WS_DIR/dep/Cargo.toml" <<'EOF'
[package]
name = "pgo_dep"
version = "0.1.0"
edition = "2021"

# oxc_sourcemap builds both outputs from the same source.
[lib]
crate-type = ["lib", "cdylib"]
EOF

cat >"$WS_DIR/dep/src/lib.rs" <<'EOF'
#[inline(never)]
pub fn hot_dep(mut x: u64) -> u64 {
    for i in 1..64 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(i);
    }
    x
}
EOF

cat >"$WS_DIR/app/Cargo.toml" <<'EOF'
[package]
name = "pgo_app"
version = "0.1.0"
edition = "2021"

[dependencies]
pgo_dep = { path = "../dep" }
EOF

cat >"$WS_DIR/app/src/main.rs" <<'EOF'
#[inline(never)]
fn local_fn(n: u64) -> u64 {
    let mut sum = 0u64;
    for i in 0..n {
        sum = sum.wrapping_add(pgo_dep::hot_dep(i));
    }
    sum
}

fn main() {
    let n = std::env::args()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(50);
    println!("{}", local_fn(n));
}
EOF

(
	cd "$WS_DIR"
	CARGO_TARGET_DIR="$TMP_DIR/pass1-target" \
		LLVM_PROFILE_FILE="$BUILD_PROFRAW_DIR/build-%p-%m.profraw" \
		RUSTFLAGS="-Cprofile-generate=$PROFRAW_DIR" \
		cargo rustc --release -p pgo_app --bin pgo_app --quiet -- -Clto=thin

	PASS1_BIN="$TMP_DIR/pass1-target/release/pgo_app"
	LLVM_PROFILE_FILE="$PROFRAW_DIR/app-%p-%m.profraw" "$PASS1_BIN" 100 >/dev/null

	"$LLVM_PROFDATA" merge -o "$PROFDATA" "$PROFRAW_DIR"/*.profraw

	PROFILE_DUMP="$("$LLVM_PROFDATA" show --all-functions "$PROFDATA")"
	if ! printf '%s\n' "$PROFILE_DUMP" | grep -q 'hot_dep'; then
		echo "error: merged profile missing pgo_dep::hot_dep" >&2
		exit 1
	fi
	if ! printf '%s\n' "$PROFILE_DUMP" | grep -q 'local_fn'; then
		echo "error: merged profile missing pgo_app::local_fn" >&2
		exit 1
	fi

	PASS2_LOG="$TMP_DIR/pass2.log"
	CARGO_TARGET_DIR="$TMP_DIR/pass2-target" \
		RUSTFLAGS="-Cprofile-use=$PROFDATA -Cstrip=none -Cllvm-args=-pgo-warn-missing-function" \
		cargo build --release --bin pgo_app 2>"$PASS2_LOG"

	if grep -E 'no profile data available.*(hot_dep|local_fn)' "$PASS2_LOG"; then
		echo "error: PGO profile failed to match Pass 2 Rust symbols (metadata hash drift)" >&2
		cat "$PASS2_LOG" >&2
		exit 1
	fi

	OUT="$("$TMP_DIR/pass2-target/release/pgo_app" 10)"
	if [[ -z "$OUT" ]]; then
		echo "error: Pass 2 binary produced empty output" >&2
		exit 1
	fi
)

echo "pgo-profile-match test passed"
