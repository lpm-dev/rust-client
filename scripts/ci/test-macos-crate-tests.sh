#!/bin/bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$repo_root/scripts/ci/macos-crate-tests.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/lpm-cli/src" "$tmp/lpm-mac/src" "$tmp/lpm-apple/src" "$tmp/lpm-nonlinux/tests" "$tmp/lpm-pure/src" "$tmp/lpm-dep"
cat > "$tmp/lpm-cli/Cargo.toml" <<'EOF'
[package]
name = "lpm-cli"
EOF
cat > "$tmp/lpm-mac/Cargo.toml" <<'EOF'
[package]
name = "lpm-mac"
EOF
cat > "$tmp/lpm-mac/src/lib.rs" <<'EOF'
#[cfg(target_os = "macos")]
pub fn mac_only() {}
EOF
cat > "$tmp/lpm-apple/Cargo.toml" <<'EOF'
[package]
name = "lpm-apple"
EOF
cat > "$tmp/lpm-apple/src/lib.rs" <<'EOF'
#[cfg(target_vendor = "apple")]
pub fn apple_only() {}
EOF
cat > "$tmp/lpm-nonlinux/Cargo.toml" <<'EOF'
[package]
name = "lpm-nonlinux"
EOF
cat > "$tmp/lpm-nonlinux/tests/smoke.rs" <<'EOF'
#[cfg(all(unix, not(target_os = "linux")))]
fn non_linux() {}
EOF
cat > "$tmp/lpm-pure/Cargo.toml" <<'EOF'
[package]
name = "lpm-pure"
EOF
cat > "$tmp/lpm-pure/src/lib.rs" <<'EOF'
pub fn portable() -> u32 { 42 }
EOF
cat > "$tmp/lpm-dep/Cargo.toml" <<'EOF'
[package]
name = "lpm-dep"
[target.'cfg(target_os = "macos")'.dependencies]
libc = "0.2"
EOF

got="$(bash "$script" "$tmp")"
expected=$'lpm-apple\nlpm-cli\nlpm-dep\nlpm-mac\nlpm-nonlinux'
if [ "$got" != "$expected" ]; then
	echo "mismatch:" >&2
	diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$got") >&2
	exit 1
fi

real_got="$(bash "$script" "$repo_root/crates")"
for must_have in lpm-cli lpm-store lpm-linker lpm-sandbox lpm-keyring lpm-cert lpm-sessions lpm-runner; do
	if ! printf '%s\n' "$real_got" | grep -qx "$must_have"; then
		echo "missing expected macOS crate: $must_have" >&2
		exit 1
	fi
done
for must_skip in lpm-registry lpm-security lpm-tunnel lpm-semver lpm-audit-corpus lpm-agent-ffi; do
	if printf '%s\n' "$real_got" | grep -qx "$must_skip"; then
		echo "unexpected pure-logic crate selected for focused macOS suite: $must_skip" >&2
		exit 1
	fi
done

echo "macos-crate-tests.sh checks passed ($(printf '%s\n' "$real_got" | wc -l | tr -d ' ') crates selected)"
