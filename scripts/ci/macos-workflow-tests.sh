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

verify_harness=0
if [ "${1:-}" = "--verify-harness" ]; then
	verify_harness=1
	shift
fi

root="${1:-tests/workflows/tests}"
cd "$root"

MACOS_PRODUCT_TESTS=(
	sandbox_filesystem_denial
	sandbox_network_denial
	lifecycle_containment
	env_folder_links
	sessions
)
markers=(-e 'target_os = "macos"' -e 'target_vendor = "apple"' -e 'not(target_os = "linux")')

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
			if [ "$directory" = support ] || [ "$directory" = harnesses ] || ! grep -rqF "${markers[@]}" "$directory"; then
				continue
			fi
			# The modules that load this directory as a submodule.
			grep -lE "^#\[path = \"$directory/|^(pub )?mod $directory;" -- *.rs | sed 's/\.rs$//' || true
		done
	} | sort -u
)

if [ "$verify_harness" -eq 1 ]; then
	harness="harnesses/workflows_macos.rs"
	if [ ! -f "$harness" ]; then
		echo "error: $root/$harness does not exist" >&2
		exit 1
	fi
	missing=0
	while IFS= read -r mod; do
		[ -z "$mod" ] && continue
		if ! grep -qxF "#[path = \"../$mod.rs\"]" "$harness"; then
			echo "error: $mod.rs is selected for focused macOS testing but is not mounted in $root/$harness" >&2
			missing=1
		fi
	done <<<"$selected"
	if [ "$missing" -ne 0 ]; then
		exit 1
	fi
fi

echo "$selected"
