#!/bin/bash
# Prints, one per line, the workflow test binaries the focused macOS suite runs.
# Linux runs every workflow test on each pull request, so these are the ones
# whose macOS behaviour Linux can't show:
#   - binaries whose source, or a module directory they load, has code for
#     macOS or for every Unix but Linux;
#   - binaries that drive macOS-only product code, such as Seatbelt, the
#     Keychain or the Sessions listener checks and menu socket, from tests
#     every Unix shares, which no marker in their source reveals.
#
# The shared support module is skipped: nearly every binary loads it, and its
# macOS-specific code is test plumbing, not a macOS behaviour under test.
set -euo pipefail

root="${1:-tests/workflows/tests}"
cd "$root"

MACOS_PRODUCT_TESTS=(
	sandbox_filesystem_denial
	sandbox_network_denial
	lifecycle_containment
	env_folder_links
	sessions
)
markers=(-e 'target_os = "macos"' -e 'not(target_os = "linux")')

for name in "${MACOS_PRODUCT_TESTS[@]}"; do
	if [ ! -f "$name.rs" ]; then
		echo "error: $name.rs is listed as a macOS product test but no longer exists" >&2
		exit 1
	fi
done

selected=$(
	{
		printf '%s\n' "${MACOS_PRODUCT_TESTS[@]}"
		for file in *.rs; do
			if grep -qF "${markers[@]}" "$file"; then
				echo "${file%.rs}"
			fi
		done
		for directory in */; do
			directory="${directory%/}"
			if [ "$directory" = support ] || ! grep -rqF "${markers[@]}" "$directory"; then
				continue
			fi
			# The binaries that load this directory as a module.
			grep -lE "^#\[path = \"$directory/|^(pub )?mod $directory;" -- *.rs | sed 's/\.rs$//' || true
		done
	} | sort -u
)

echo "$selected"
