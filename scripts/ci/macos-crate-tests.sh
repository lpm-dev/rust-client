#!/bin/bash
# Prints, one per line, the workspace crates the focused macOS suite builds and tests.
# Linux runs every workspace crate on each pull request, so focused macOS builds
# only the crates whose manifest, build script, or source has macOS-specific or
# non-Linux Unix code, plus required crates that exercise macOS filesystem/CLI
# behavior without a cfg marker (`lpm-cli`, extracted `lpm-cli-*` crates,
# `lpm-workspace`, `lpm-integration-tests`).
# Release verification (`suite: full`) still runs the entire workspace on macOS.
set -euo pipefail

root="${1:-.}"
cd "$root"

REQUIRED_CRATES=(
	lpm-cli
	lpm-integration-tests
	lpm-sigstore
	lpm-workspace
)
markers=(-e 'target_os = "macos"' -e 'target_vendor = "apple"' -e 'not(target_os = "linux")')

package_name() {
	awk '
		/^[[:space:]]*\[package\][[:space:]]*(#.*)?$/ { in_pkg = 1; next }
		/^[[:space:]]*\[/ { in_pkg = 0 }
		in_pkg && /^[[:space:]]*name[[:space:]]*=/ {
			line = $0
			sub(/^[[:space:]]*name[[:space:]]*=[[:space:]]*/, "", line)
			if (substr(line, 1, 1) == "\"") {
				sub(/^"/, "", line)
				sub(/".*$/, "", line)
				print line
				exit
			} else if (substr(line, 1, 1) == "\x27") {
				sub(/^\x27/, "", line)
				sub(/\x27.*$/, "", line)
				print line
				exit
			}
		}
	' "$1"
}

manifests=()
for manifest in crates/*/Cargo.toml tests/integration/Cargo.toml; do
	[ -f "$manifest" ] && manifests+=("$manifest")
done

all_names=()
for manifest in ${manifests[@]+"${manifests[@]}"}; do
	name="$(package_name "$manifest")"
	[ -n "$name" ] && all_names+=("$name")
done

for req in "${REQUIRED_CRATES[@]}"; do
	if [ "${#all_names[@]}" -eq 0 ] || ! printf '%s\n' "${all_names[@]}" | grep -qxF "$req"; then
		echo "error: required focused macOS crate '$req' was not found under $root" >&2
		exit 1
	fi
done

selected=$(
	{
		printf '%s\n' "${REQUIRED_CRATES[@]}"
		for manifest in ${manifests[@]+"${manifests[@]}"}; do
			name="$(package_name "$manifest")"
			if [[ "$name" == lpm-cli-* ]]; then
				echo "$name"
				continue
			fi
			dir="${manifest%/Cargo.toml}"
			paths=("$manifest")
			[ -f "$dir/build.rs" ] && paths+=("$dir/build.rs")
			[ -d "$dir/src" ] && paths+=("$dir/src")
			[ -d "$dir/tests" ] && paths+=("$dir/tests")
			if grep -rqF "${markers[@]}" "${paths[@]}"; then
				[ -n "$name" ] && echo "$name"
			fi
		done
	} | sort -u
)

echo "$selected"
