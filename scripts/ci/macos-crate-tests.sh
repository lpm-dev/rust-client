#!/bin/bash
# Prints, one per line, the workspace crates the focused macOS suite builds and tests.
# Linux runs every workspace crate on each pull request, so focused macOS builds
# only the crates whose manifest or source has macOS-specific or non-Linux Unix
# code, plus `lpm-cli` (whose feature-built `lpm-rs` binary also serves the
# focused macOS workflow tests). Release verification (`suite: full`) still runs
# the entire workspace on macOS.
set -euo pipefail

root="${1:-crates}"
cd "$root"

REQUIRED_CRATES=(
	lpm-cli
)
markers=(-e 'target_os = "macos"' -e 'target_vendor = "apple"' -e 'not(target_os = "linux")')

for name in "${REQUIRED_CRATES[@]}"; do
	if [ ! -f "$name/Cargo.toml" ]; then
		echo "error: $name/Cargo.toml is required by the focused macOS suite but does not exist" >&2
		exit 1
	fi
done

selected=$(
	{
		printf '%s\n' "${REQUIRED_CRATES[@]}"
		for manifest in */Cargo.toml; do
			crate="${manifest%/Cargo.toml}"
			paths=("$manifest")
			[ -d "$crate/src" ] && paths+=("$crate/src")
			[ -d "$crate/tests" ] && paths+=("$crate/tests")
			if grep -rqF "${markers[@]}" "${paths[@]}"; then
				echo "$crate"
			fi
		done
	} | sort -u
)

echo "$selected"
