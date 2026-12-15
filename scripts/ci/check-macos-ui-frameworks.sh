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
