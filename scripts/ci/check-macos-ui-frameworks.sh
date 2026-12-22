#!/bin/bash
# The CLI loads AppKit only in the `lpm sessions` menu process, with dlopen.
# A release executable that links a UI framework, or Foundation, would load
# it at the start of every command.
set -euo pipefail

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <executable>" >&2
	exit 2
fi

linked="$(otool -L "$1" | tail -n +2)"
if printf '%s\n' "$linked" | grep -E '/(AppKit|Cocoa|SwiftUI|Carbon|UIKit|Foundation)\.framework/'; then
	echo "error: $1 links a UI framework or Foundation, which every command would then load" >&2
	exit 1
fi
echo "No UI framework or Foundation linked by $1"

load_commands="$(otool -l "$1")"

if ! printf '%s\n' "$load_commands" | awk '
	function check_block() {
		if (in_build) {
			seen_build++
			if (!minos_ok) bad_build++
		}
	}
	/^Load command / { check_block(); in_build = 0; minos_ok = 0 }
	/cmd LC_BUILD_VERSION$/ { in_build = 1 }
	in_build && /^[[:space:]]*minos[[:space:]]+/ {
		ver = $2
		split(ver, parts, ".")
		if ((parts[1] + 0) >= 15) minos_ok = 1
	}
	END {
		check_block()
		exit((seen_build > 0 && bad_build == 0) ? 0 : 1)
	}
'; then
	echo "error: $1 must declare LC_BUILD_VERSION minos >= 15.0" >&2
	exit 1
fi

# The release's linker script delays every framework, or none where that isn't
# safe, and never on Intel. A single one loaded normally would open
# CoreFoundation at the start of every command.
frameworks="$(printf '%s\n' "$load_commands" | awk '
	function finish() { if (name != "") print (delayed ? "delayed" : "normal"), name }
	/^Load command / { finish(); name = ""; delayed = 0 }
	/^ +name \/System\/Library\/(Private)?Frameworks\// { name = $2 }
	/^ +options .*delay-init/ { delayed = 1 }
	END { finish() }
')"
architecture="$(lipo -archs "$1")"
if ! grep -q '^delayed ' <<<"$frameworks"; then
	if [ "$architecture" = arm64 ]; then
		slower="$1 loads every framework at start-up, so every command starts about 2 ms later, because delaying them wasn't safe in this build. The linker script's output says why."
		if [ "${REQUIRE_DELAYED_FRAMEWORKS:-false}" = true ]; then
			echo "::error title=macOS start-up::$slower To release it anyway, set the repository variable ALLOW_SLOWER_MACOS_START to true."
			exit 1
		fi
		echo "::warning title=macOS start-up::$slower"
	fi
	echo "$1 loads its frameworks normally"
	exit 0
fi
if [ "$architecture" != arm64 ]; then
	echo "error: $1 delays a framework, which breaks $architecture code" >&2
	exit 1
fi
if grep '^normal ' <<<"$frameworks" >&2; then
	echo "error: $1 delays some frameworks but loads these at start-up" >&2
	exit 1
fi
for framework in CoreFoundation Security CoreServices LocalAuthentication; do
	if ! grep -q "^delayed .*/$framework.framework/" <<<"$frameworks"; then
		echo "error: $1 doesn't link $framework" >&2
		exit 1
	fi
done
echo "Every framework that $1 links is delayed"
