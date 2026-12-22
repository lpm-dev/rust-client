#!/bin/bash
# Runs commands that open the frameworks a release may delay, which `--version`
# never does. A load the linker broke can hang, so each command has a time limit.
set -euo pipefail

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <lpm executable>" >&2
	exit 2
fi
lpm="$1"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/home" "$work/project"
printf '{"name":"framework-smoke","version":"0.1.0"}\n' >"$work/project/package.json"
printf '{"vault":"delay-load-probe-00000000"}\n' >"$work/project/lpm.json"
# A signed-in session, which makes `whoami` look for its token in the Keychain.
# sha256("access\0https://lpm.dev")
printf '{"version":1,"credentials":{"41c1b09ae272839b0a1fd749b7a4aa267af0170297f6b5b887c2b1157efb9c93":{"state":"active","backend":"shared_keychain","credential_digest":"%064d","stale_file_cleanup_pending":false,"legacy_keychain_cleanup_pending":false}}}\n' 0 \
	>"$work/home/.credential-authority.json"

fail() {
	printf 'error: %s\n%s\n' "$1" "$output" >&2
	exit 1
}

# dyld prints what it opens, unless the executable is signed for release. macOS
# drops the variable that asks for it from the environment it starts perl with.
# shellcheck disable=SC2016
run() {
	status=0
	output="$(cd "$work/project" && env -i PATH="$PATH" HOME="$work/home" LPM_HOME="$work/home" \
		LPM_NO_UPDATE_CHECK=1 LPM_DISABLE_TELEMETRY=1 \
		perl -e '$ENV{DYLD_PRINT_INITIALIZERS} = 1; alarm 60; exec @ARGV or exit 127' "$lpm" "$@" 2>&1)" || status=$?
	if [ "$status" -eq 101 ] || [ "$status" -ge 126 ] || [[ "$output" == *panicked* || "$output" == *LAContext* ]]; then
		fail "\`lpm $*\` crashed or hung (status $status)"
	fi
}

run --version
prints_initializers=false
if [[ "$output" == *"running initializer"* ]]; then
	prints_initializers=true
	if otool -l "$lpm" | grep -q 'options delay-init' && [[ "$output" == *CoreFoundation.framework* ]]; then
		fail "\`lpm --version\` opened CoreFoundation"
	fi
fi

for command in whoami "env list"; do
	# shellcheck disable=SC2086
	run $command --json
	[[ "$output" == *'"success":'* ]] || fail "\`lpm $command\` printed no result"
	if "$prints_initializers" && [[ "$output" != *CoreFoundation.framework* ]]; then
		fail "\`lpm $command\` never opened CoreFoundation, so this proves nothing"
	fi
done
echo "Commands that open macOS frameworks work in $lpm"
