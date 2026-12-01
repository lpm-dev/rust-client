#!/bin/bash

set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
helper="$repo_root/scripts/ci/with-unlocked-gnome-keyring.sh"
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/bin"

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

# Every fake appends one line to $LPM_TEST_LOG. The fake dbus-send reports the
# Secret Service as registered from poll number $LPM_TEST_REGISTERED_FROM on,
# once the fake daemon has started. The fake daemon runs until it is stopped,
# exits with $LPM_TEST_DAEMON_EXIT at once when that is set, and exits with 4
# on SIGUSR1.
cat > "$fixture/bin/dbus-run-session" <<'EOF'
#!/bin/bash
set -euo pipefail
mode=$(stat -c %a "$XDG_RUNTIME_DIR" 2>/dev/null || stat -f %Lp "$XDG_RUNTIME_DIR")
case "$1" in
  --config-file=*) config=${1#--config-file=}; shift ;;
  *) echo "fake dbus-run-session: expected --config-file=" >&2; exit 64 ;;
esac
servicedirs=$(grep -c -i servicedir "$config" || true)
echo "dbus-run-session runtime_dir=$XDG_RUNTIME_DIR mode=$mode servicedirs=$servicedirs" >> "$LPM_TEST_LOG"
[ "$1" = -- ] || { echo "fake dbus-run-session: expected --" >&2; exit 64; }
shift
DBUS_SESSION_BUS_ADDRESS=unix:path=/fake/bus exec "$@"
EOF

cat > "$fixture/bin/gnome-keyring-daemon" <<'EOF'
#!/bin/bash
set -euo pipefail
trap 'echo "gnome-keyring-daemon stopped" >> "$LPM_TEST_LOG"; exit 0' TERM
trap 'exit 4' USR1
echo "gnome-keyring-daemon $* runtime_dir=$XDG_RUNTIME_DIR password=$(cat)" >> "$LPM_TEST_LOG"
echo "fake daemon diagnostics" >&2
echo $$ > "$LPM_TEST_DAEMON_PID"
[ -z "${LPM_TEST_DAEMON_EXIT:-}" ] || exit "$LPM_TEST_DAEMON_EXIT"
while :; do
  /bin/sleep 1 &
  wait $! || true
done
EOF

cat > "$fixture/bin/dbus-send" <<'EOF'
#!/bin/bash
set -euo pipefail
polls=$(( $(cat "$LPM_TEST_POLLS" 2>/dev/null || echo 0) + 1 ))
echo "$polls" > "$LPM_TEST_POLLS"
[ "$DBUS_SESSION_BUS_ADDRESS" = unix:path=/fake/bus ] || exit 1
if [ -s "$LPM_TEST_DAEMON_PID" ] && [ "$LPM_TEST_REGISTERED_FROM" != never ] &&
  [ "$polls" -ge "$LPM_TEST_REGISTERED_FROM" ]; then
  echo '   boolean true'
else
  echo '   boolean false'
fi
EOF

cat > "$fixture/bin/sleep" <<'EOF'
#!/bin/bash
EOF
chmod +x "$fixture/bin/"*

export PATH="$fixture/bin:$PATH"
export LPM_TEST_LOG="$fixture/log"
export LPM_TEST_POLLS="$fixture/polls"
export LPM_TEST_DAEMON_PID="$fixture/daemon.pid"

reset() {
  rm -f "$LPM_TEST_LOG" "$LPM_TEST_POLLS" "$LPM_TEST_DAEMON_PID"
  : > "$LPM_TEST_LOG"
  unset LPM_TEST_DAEMON_EXIT
}

runtime_dir_from_log() {
  sed -n 's/^dbus-run-session runtime_dir=\([^ ]*\) .*/\1/p' "$LPM_TEST_LOG"
}

# The command runs once the Secret Service is registered, in the private
# runtime dir and on a bus that can't start a daemon on demand, and its exit
# status is the helper's. The daemon stays in the foreground and is stopped
# after the command.
reset
status=0
# shellcheck disable=SC2016
LPM_TEST_REGISTERED_FROM=3 "$helper" bash -c \
  'echo "command runtime_dir=$XDG_RUNTIME_DIR bus=$DBUS_SESSION_BUS_ADDRESS" >> "$LPM_TEST_LOG"; exit 7' || status=$?
[ "$status" -eq 7 ] || fail "the command's exit status 7 came back as $status"
runtime_dir=$(runtime_dir_from_log)
case "$runtime_dir" in
  /run/user/*|'') fail "the keyring did not get a private runtime dir: '$runtime_dir'" ;;
esac
grep -qx "dbus-run-session runtime_dir=$runtime_dir mode=700 servicedirs=0" "$LPM_TEST_LOG" ||
  fail "the private runtime dir is not owner-only, or the bus can start services: $(head -1 "$LPM_TEST_LOG")"
[ ! -e "$runtime_dir" ] || fail "the private runtime dir was left behind: $runtime_dir"
expected="dbus-run-session runtime_dir=$runtime_dir mode=700 servicedirs=0
gnome-keyring-daemon --foreground --unlock --components=secrets runtime_dir=$runtime_dir password=lpm-ci
command runtime_dir=$runtime_dir bus=unix:path=/fake/bus
gnome-keyring-daemon stopped"
[ "$(cat "$LPM_TEST_LOG")" = "$expected" ] ||
  fail "unexpected call sequence:
$(cat "$LPM_TEST_LOG")"
[ "$(cat "$LPM_TEST_POLLS")" -eq 3 ] || fail "expected 3 registration polls, got $(cat "$LPM_TEST_POLLS")"

# When the Secret Service never registers, the helper fails with a clear error
# after the wait and never runs the command.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=never LPM_CI_KEYRING_WAIT_SECONDS=2 "$helper" \
  bash -c 'echo "command ran" >> "$LPM_TEST_LOG"' 2>&1) || status=$?
[ "$status" -eq 1 ] || fail "an unregistered Secret Service exited $status, not 1"
grep -q 'did not register org.freedesktop.secrets on the session bus within 2s' <<<"$output" ||
  fail "missing registration error, got: $output"
! grep -q 'command ran' "$LPM_TEST_LOG" || fail "the command ran without a Secret Service"
[ "$(cat "$LPM_TEST_POLLS")" -eq 20 ] || fail "expected 20 polls in 2s, got $(cat "$LPM_TEST_POLLS")"
runtime_dir=$(runtime_dir_from_log)
[ -n "$runtime_dir" ] && [ ! -e "$runtime_dir" ] || fail "the private runtime dir was left behind after a failure: '$runtime_dir'"

# When the daemon exits before it registers, the helper says so with its exit
# status and log, and never runs the command.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=3 LPM_TEST_DAEMON_EXIT=3 "$helper" \
  bash -c 'echo "command ran" >> "$LPM_TEST_LOG"' 2>&1) || status=$?
[ "$status" -eq 1 ] || fail "a daemon that exited early made the helper exit $status, not 1"
grep -q 'gnome-keyring-daemon exited with status 3 before it registered org.freedesktop.secrets' <<<"$output" ||
  fail "missing early-exit error, got: $output"
grep -q 'fake daemon diagnostics' <<<"$output" || fail "the daemon's log was not shown, got: $output"
! grep -q 'command ran' "$LPM_TEST_LOG" || fail "the command ran after the daemon exited"

# When the daemon exits while the command runs, the helper keeps the command's
# exit status and says the daemon exited, with its status and log.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=1 "$helper" \
  bash -c 'kill -USR1 "$(cat "$LPM_TEST_DAEMON_PID")"; /bin/sleep 1; exit 5' 2>&1) || status=$?
[ "$status" -eq 5 ] || fail "the command's exit status 5 came back as $status"
grep -q 'gnome-keyring-daemon exited with status 4 while the command ran' <<<"$output" ||
  fail "missing exit-during-run report, got: $output"
grep -q 'fake daemon diagnostics' <<<"$output" || fail "the daemon's log was not shown, got: $output"

# With no command, it prints usage and starts nothing.
reset
status=0
output=$("$helper" 2>&1) || status=$?
[ "$status" -eq 2 ] || fail "no command exited $status, not 2"
grep -q '^usage: ' <<<"$output" || fail "missing usage, got: $output"
[ ! -s "$LPM_TEST_LOG" ] || fail "started a session without a command: $(cat "$LPM_TEST_LOG")"

echo "with-unlocked-gnome-keyring tests passed"
