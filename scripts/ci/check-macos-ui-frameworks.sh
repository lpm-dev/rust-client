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

# The linker's helper for delayed values breaks Intel code, so an Intel
# executable must load every framework normally.
if [ "$(lipo -archs "$1")" = x86_64 ]; then
	if printf '%s\n' "$load_commands" | grep -q 'options delay-init'; then
		echo "error: $1 delays a framework, which is unsafe on Intel" >&2
		exit 1
	fi
	echo "No framework is delayed in the Intel executable $1"
	exit 0
fi

# Every linked Apple system or private framework (normal, weak, reexport, or
# upward) must use delay-init, and all four expected frameworks must be present
# as validated delay-init load commands so no dependency can pull CoreFoundation
# into startup initializers eagerly.
if ! printf '%s\n' "$load_commands" | awk '
	BEGIN {
		req["/System/Library/Frameworks/CoreFoundation.framework/"] = 0
		req["/System/Library/Frameworks/Security.framework/"] = 0
		req["/System/Library/Frameworks/CoreServices.framework/"] = 0
		req["/System/Library/Frameworks/LocalAuthentication.framework/"] = 0
	}
	function check_block() {
		if (in_dylib && is_framework) {
			if (!delayed) {
				printf "error: eagerly linked Apple framework without delay-init: %s\n", fw_name > "/dev/stderr"
				bad++
			} else {
				for (prefix in req) {
					if (index(fw_name, prefix) == 1) {
						req[prefix]++
					}
				}
			}
		}
	}
	/^Load command / { check_block(); in_dylib = 0; is_framework = 0; delayed = 0; fw_name = "" }
	/cmd LC_(LOAD|LOAD_WEAK|REEXPORT|LOAD_UPWARD)_DYLIB$/ { in_dylib = 1 }
	in_dylib && /\/System\/Library\/(Frameworks|PrivateFrameworks)\/[^[:space:]]+\.framework\// {
		is_framework = 1
		fw_name = $2
	}
	in_dylib && /options delay-init/ { delayed = 1 }
	END {
		check_block()
		for (prefix in req) {
			if (req[prefix] == 0) {
				printf "error: missing expected delay-init load command for %s\n", prefix > "/dev/stderr"
				bad++
			}
		}
		exit(bad == 0 ? 0 : 1)
	}
'; then
	exit 1
fi
echo "All linked Apple frameworks (including CoreFoundation, Security, CoreServices, LocalAuthentication) use delay-init with minos >= 15.0 in $1"
