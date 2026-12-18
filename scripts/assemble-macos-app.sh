#!/bin/bash
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
	echo "usage: $0 <executable> <app-bundle> <provisioning-profile> [version]" >&2
	exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
EXECUTABLE="$1"
APP_BUNDLE="$2"
PROVISIONING_PROFILE="$3"
if [ "$#" -eq 4 ]; then
	BUNDLE_SHORT_VERSION="$4"
else
	BUNDLE_SHORT_VERSION="$(
		awk '
			/^\[workspace\.package\]/ { in_section = 1; next }
			/^\[/ { in_section = 0 }
			in_section && /^[[:space:]]*version[[:space:]]*=/ {
				sub(/^[^"]*"/, "")
				sub(/".*$/, "")
				print
				exit
			}
		' "$REPO_ROOT/Cargo.toml"
	)"
fi
INFO_PLIST="$REPO_ROOT/macos/LPMCLI-Info.plist"
ICON="$REPO_ROOT/macos/LPMCLI.icns"

if [ "$(uname -s)" != "Darwin" ]; then
	echo "error: macOS app assembly requires macOS" >&2
	exit 1
fi

if [ -z "$BUNDLE_SHORT_VERSION" ] || ! printf '%s\n' "$BUNDLE_SHORT_VERSION" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'; then
	echo "error: invalid macOS app bundle version: '$BUNDLE_SHORT_VERSION'" >&2
	exit 1
fi
BUNDLE_VERSION="${BUNDLE_SHORT_VERSION%%[-+]*}"

for source_file in "$EXECUTABLE" "$PROVISIONING_PROFILE" "$INFO_PLIST" "$ICON"; do
	if [ ! -f "$source_file" ] || [ -L "$source_file" ]; then
		echo "error: required app source is not a regular file: $source_file" >&2
		exit 1
	fi
done

if [ -e "$APP_BUNDLE" ] || [ -L "$APP_BUNDLE" ]; then
	if [ ! -d "$APP_BUNDLE" ] || [ -L "$APP_BUNDLE" ] || [ -n "$(find "$APP_BUNDLE" -mindepth 1 -print -quit)" ]; then
		echo "error: app destination must be absent or an empty real directory: $APP_BUNDLE" >&2
		exit 1
	fi
else
	mkdir -p "$APP_BUNDLE"
fi

"$SCRIPT_DIR/validate-macos-icon.sh" >/dev/null
bundle_executable="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$INFO_PLIST")"
if [ "$bundle_executable" != "lpm-rs" ]; then
	echo "error: CFBundleExecutable must be lpm-rs" >&2
	exit 1
fi

mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
BUNDLE_INFO_PLIST="$APP_BUNDLE/Contents/Info.plist"
cp "$INFO_PLIST" "$BUNDLE_INFO_PLIST"
/usr/libexec/PlistBuddy -c "Delete :CFBundleShortVersionString" "$BUNDLE_INFO_PLIST" >/dev/null 2>&1 || true
/usr/libexec/PlistBuddy -c "Delete :CFBundleVersion" "$BUNDLE_INFO_PLIST" >/dev/null 2>&1 || true
/usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string $BUNDLE_SHORT_VERSION" "$BUNDLE_INFO_PLIST"
/usr/libexec/PlistBuddy -c "Add :CFBundleVersion string $BUNDLE_VERSION" "$BUNDLE_INFO_PLIST"
actual_short_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$BUNDLE_INFO_PLIST")"
actual_bundle_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$BUNDLE_INFO_PLIST")"
if [ "$actual_short_version" != "$BUNDLE_SHORT_VERSION" ] || [ "$actual_bundle_version" != "$BUNDLE_VERSION" ]; then
	echo "error: failed to stamp bundle version metadata into $BUNDLE_INFO_PLIST" >&2
	exit 1
fi
cp "$ICON" "$APP_BUNDLE/Contents/Resources/LPMCLI.icns"
cp "$EXECUTABLE" "$APP_BUNDLE/Contents/MacOS/lpm-rs"
cp "$PROVISIONING_PROFILE" "$APP_BUNDLE/Contents/embedded.provisionprofile"
chmod 644 \
	"$BUNDLE_INFO_PLIST" \
	"$APP_BUNDLE/Contents/Resources/LPMCLI.icns" \
	"$APP_BUNDLE/Contents/embedded.provisionprofile"
chmod 755 "$APP_BUNDLE/Contents/MacOS/lpm-rs"

unexpected_entries="$(
	cd "$APP_BUNDLE"
	find . -print | grep -Ev '^(\.|\./Contents|\./Contents/Info\.plist|\./Contents/embedded\.provisionprofile|\./Contents/MacOS|\./Contents/MacOS/lpm-rs|\./Contents/Resources|\./Contents/Resources/LPMCLI\.icns)$' || true
)"
if [ -n "$unexpected_entries" ]; then
	echo "error: unsigned app assembly produced unexpected entries:" >&2
	printf '%s\n' "$unexpected_entries" >&2
	exit 1
fi

echo "Assembled $APP_BUNDLE"
