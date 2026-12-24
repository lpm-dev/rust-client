#!/bin/bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$repo_root/scripts/ci/macos-crate-tests.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p \
	"$tmp/crates/lpm-cli/src" \
	"$tmp/crates/lpm-cli-extracted/src" \
	"$tmp/crates/lpm-sigstore/src" \
	"$tmp/crates/lpm-workspace/src" \
	"$tmp/crates/lpm-mac/src" \
	"$tmp/crates/lpm-apple/src" \
	"$tmp/crates/lpm-build-script" \
	"$tmp/crates/lpm-nonlinux/tests" \
	"$tmp/crates/lpm-pure/src" \
	"$tmp/crates/lpm-dep" \
	"$tmp/tests/integration/tests"

cat > "$tmp/crates/lpm-cli/Cargo.toml" <<'EOF'
[package]
name = "lpm-cli"
EOF
cat > "$tmp/crates/lpm-cli-extracted/Cargo.toml" <<'EOF'
[package]
name = "lpm-cli-extracted"
EOF
cat > "$tmp/crates/lpm-cli-extracted/src/lib.rs" <<'EOF'
#[cfg(unix)]
pub fn unix_only() {}
EOF
cat > "$tmp/crates/lpm-sigstore/Cargo.toml" <<'EOF'
[package]
name = "lpm-sigstore"
EOF
cat > "$tmp/crates/lpm-workspace/Cargo.toml" <<'EOF'
[package]
name = "lpm-workspace"
EOF
cat > "$tmp/tests/integration/Cargo.toml" <<'EOF'
[package]
name = "lpm-integration-tests"
EOF
cat > "$tmp/crates/lpm-mac/Cargo.toml" <<'EOF'
[package]
name = "lpm-mac"
EOF
cat > "$tmp/crates/lpm-mac/src/lib.rs" <<'EOF'
#[cfg(target_os = "macos")]
pub fn mac_only() {}
EOF
cat > "$tmp/crates/lpm-apple/Cargo.toml" <<'EOF'
[package]
name = "lpm-apple"
EOF
cat > "$tmp/crates/lpm-apple/src/lib.rs" <<'EOF'
#[cfg(target_vendor = "apple")]
pub fn apple_only() {}
EOF
cat > "$tmp/crates/lpm-build-script/Cargo.toml" <<'EOF'
[package]
  name = 'lpm-build-script-pkg'
EOF
cat > "$tmp/crates/lpm-build-script/build.rs" <<'EOF'
fn main() { let _ = cfg!(target_os = "macos"); }
EOF
cat > "$tmp/crates/lpm-nonlinux/Cargo.toml" <<'EOF'
[package]
name = "lpm-nonlinux"
EOF
cat > "$tmp/crates/lpm-nonlinux/tests/smoke.rs" <<'EOF'
#[cfg(all(unix, not(target_os = "linux")))]
fn non_linux() {}
EOF
cat > "$tmp/crates/lpm-pure/Cargo.toml" <<'EOF'
[package]
name = "lpm-pure"
EOF
cat > "$tmp/crates/lpm-pure/src/lib.rs" <<'EOF'
pub fn portable() -> u32 { 42 }
EOF
cat > "$tmp/crates/lpm-dep/Cargo.toml" <<'EOF'
[package]
name = "lpm-dep"
[target.'cfg(target_os = "macos")'.dependencies]
libc = "0.2"
EOF

got="$(bash "$script" "$tmp")"
expected=$'lpm-apple\nlpm-build-script-pkg\nlpm-cli\nlpm-cli-extracted\nlpm-dep\nlpm-integration-tests\nlpm-mac\nlpm-nonlinux\nlpm-sigstore\nlpm-workspace'
if [ "$got" != "$expected" ]; then
	echo "mismatch:" >&2
	diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$got") >&2
	exit 1
fi

empty_tmp="$(mktemp -d)"
trap 'rm -rf "$tmp" "$empty_tmp"' EXIT
if err="$(bash "$script" "$empty_tmp" 2>&1)"; then
	echo "expected empty root to fail cleanly" >&2
	exit 1
fi
if ! printf '%s\n' "$err" | grep -qF "required focused macOS crate 'lpm-cli' was not found"; then
	echo "unexpected empty-root error: $err" >&2
	exit 1
fi

real_got="$(bash "$script" "$repo_root")"
for must_have in lpm-cli lpm-cli-approval lpm-cli-cache lpm-cli-config lpm-cli-core lpm-cli-env lpm-cli-infra lpm-cli-install lpm-cli-mcp lpm-cli-self-update lpm-cli-sessions lpm-cli-ui lpm-cli-test-support lpm-sigstore lpm-integration-tests lpm-workspace lpm-store lpm-linker lpm-sandbox lpm-keyring lpm-cert lpm-sessions lpm-runner; do
	if ! printf '%s\n' "$real_got" | grep -qxF "$must_have"; then
		echo "missing expected macOS crate: $must_have" >&2
		exit 1
	fi
done
for must_skip in lpm-semver lpm-audit-corpus lpm-agent-ffi lpm-workflows; do
	if printf '%s\n' "$real_got" | grep -qxF "$must_skip"; then
		echo "unexpected pure-logic crate selected for focused macOS suite: $must_skip" >&2
		exit 1
	fi
done

echo "macos-crate-tests.sh checks passed ($(printf '%s\n' "$real_got" | wc -l | tr -d ' ') crates selected)"
