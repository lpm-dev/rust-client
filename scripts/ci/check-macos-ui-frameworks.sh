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
for framework in CoreFoundation Security CoreServices LocalAuthentication; do
	path_fragment="/System/Library/Frameworks/${framework}.framework/"
	if printf '%s\n' "$linked" | grep -Fq "$path_fragment"; then
		if ! printf '%s\n' "$load_commands" | awk -v needle="$path_fragment" '
			/^Load command / { in_dylib = 0; matched = 0; delayed = 0 }
			/cmd LC_LOAD_DYLIB$/ { in_dylib = 1 }
			in_dylib && index($0, needle) { matched = 1 }
			in_dylib && /options delay-init/ { delayed = 1 }
			in_dylib && matched && delayed { ok = 1 }
			END { exit(ok ? 0 : 1) }
		'; then
			echo "error: $1 eagerly links ${framework}.framework without delay-init" >&2
			exit 1
		fi
	fi
done
echo "All linked Apple frameworks use delay-init in $1"
