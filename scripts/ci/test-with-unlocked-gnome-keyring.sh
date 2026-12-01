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

# Every fake appends one line to $LPM_TEST_LOG.
# - dbus-run-session records the runtime dir, its mode, the bus config's
#   listen address and any service dirs or includes in it.
# - gnome-keyring-daemon records its arguments and environment, writes its pid
#   once it has started (never, when $LPM_TEST_DAEMON_EXIT makes it exit at
#   once), runs until stopped, and exits 4 on SIGUSR1. It takes a moment to
#   stop, so a helper that doesn't wait for it misses its "stopped" line.
# - dbus-send counts every registration poll, and separately those after the
#   daemon started; it reports the Secret Service registered from that
#   second count's $LPM_TEST_REGISTERED_FROM on, and the default collection's
#   Locked property as $LPM_TEST_LOCKED.
cat > "$fixture/bin/dbus-run-session" <<'EOF'
#!/bin/bash
set -euo pipefail
mode=$(stat -c %a "$XDG_RUNTIME_DIR" 2>/dev/null || stat -f %Lp "$XDG_RUNTIME_DIR")
case "$1" in
  --config-file=*) config=${1#--config-file=}; shift ;;
  *) echo "fake dbus-run-session: expected --config-file=" >&2; exit 64 ;;
esac
servicedirs=$(grep -c -i servicedir "$config" || true)
includes=$(grep -c -i '<include' "$config" || true)
listen=$(sed -n 's|.*<listen>\(.*\)</listen>.*|\1|p' "$config")
echo "dbus-run-session runtime_dir=$XDG_RUNTIME_DIR mode=$mode servicedirs=$servicedirs includes=$includes" >> "$LPM_TEST_LOG"
echo "$listen" > "$LPM_TEST_LISTEN"
[ "$1" = -- ] || { echo "fake dbus-run-session: expected --" >&2; exit 64; }
shift
DBUS_SESSION_BUS_ADDRESS=unix:path=/fake/bus exec "$@"
EOF

cat > "$fixture/bin/gnome-keyring-daemon" <<'EOF'
#!/bin/bash
set -euo pipefail
trap '/bin/sleep 0.2; echo "gnome-keyring-daemon stopped" >> "$LPM_TEST_LOG"; exit 0' TERM
trap 'exit 4' USR1
echo "gnome-keyring-daemon $* runtime_dir=$XDG_RUNTIME_DIR session=${XDG_SESSION_ID:-unset} data_home=${XDG_DATA_HOME:-unset} password=$(cat)" >> "$LPM_TEST_LOG"
echo "fake daemon diagnostics" >&2
[ -z "${LPM_TEST_DAEMON_EXIT:-}" ] || exit "$LPM_TEST_DAEMON_EXIT"
echo $$ > "$LPM_TEST_DAEMON_PID"
while :; do
  /bin/sleep 1 &
  wait $! || true
done
EOF

cat > "$fixture/bin/dbus-send" <<'EOF'
#!/bin/bash
set -euo pipefail
[ "$DBUS_SESSION_BUS_ADDRESS" = unix:path=/fake/bus ] || exit 1
case " $* " in
  *" string:Locked "*)
    echo "   variant       boolean ${LPM_TEST_LOCKED:-false}"
    exit 0
    ;;
esac
polls=$(( $(cat "$LPM_TEST_POLLS" 2>/dev/null || echo 0) + 1 ))
echo "$polls" > "$LPM_TEST_POLLS"
if [ -s "$LPM_TEST_DAEMON_PID" ]; then
  started=$(( $(cat "$LPM_TEST_STARTED_POLLS" 2>/dev/null || echo 0) + 1 ))
  echo "$started" > "$LPM_TEST_STARTED_POLLS"
  if [ "$LPM_TEST_REGISTERED_FROM" != never ] && [ "$started" -ge "$LPM_TEST_REGISTERED_FROM" ]; then
    echo '   boolean true'
    exit 0
  fi
fi
echo '   boolean false'
EOF

cat > "$fixture/bin/sleep" <<'EOF'
#!/bin/bash
EOF
chmod +x "$fixture/bin/"*

export PATH="$fixture/bin:$PATH"
export LPM_TEST_LOG="$fixture/log"
export LPM_TEST_POLLS="$fixture/polls"
export LPM_TEST_STARTED_POLLS="$fixture/started-polls"
export LPM_TEST_DAEMON_PID="$fixture/daemon.pid"
export LPM_TEST_LISTEN="$fixture/listen"

reset() {
  rm -f "$LPM_TEST_LOG" "$LPM_TEST_POLLS" "$LPM_TEST_STARTED_POLLS" "$LPM_TEST_DAEMON_PID" "$LPM_TEST_LISTEN"
  : > "$LPM_TEST_LOG"
  unset LPM_TEST_DAEMON_EXIT LPM_TEST_LOCKED
}

runtime_dir_from_log() {
  sed -n 's/^dbus-run-session runtime_dir=\([^ ]*\) .*/\1/p' "$LPM_TEST_LOG"
}

# Whether a process still runs: an exited one nobody has reaped yet, as in a
# container whose init doesn't reap orphans, doesn't count.
process_running() {
  local state
  state=$(ps -o stat= -p "$1" 2>/dev/null) || return 1
  [[ -n $state && $state != Z* ]]
}

# Waits up to 2 s for the fake daemon's "stopped" line.
daemon_stopped() {
  local _
  for _ in $(seq 1 40); do
    grep -qx 'gnome-keyring-daemon stopped' "$LPM_TEST_LOG" && return 0
    /bin/sleep 0.05
  done
  return 1
}

# The command runs once the Secret Service is registered and its default
# collection unlocked, in the private runtime dir and on a bus that can't start
# a daemon on demand, and its exit status is the helper's. The daemon runs in
# the foreground with its own data dir and no login session, and the helper
# waits for it to stop. A failed command shows the daemon's state and log.
reset
status=0
# shellcheck disable=SC2016
output=$(XDG_SESSION_ID=c1 LPM_TEST_REGISTERED_FROM=3 "$helper" bash -c \
  'echo "command runtime_dir=$XDG_RUNTIME_DIR bus=$DBUS_SESSION_BUS_ADDRESS" >> "$LPM_TEST_LOG"; exit 7' 2>&1) ||
  status=$?
[ "$status" -eq 7 ] || fail "the command's exit status 7 came back as $status: $output"
runtime_dir=$(runtime_dir_from_log)
case "$runtime_dir" in
  /run/user/*|'') fail "the keyring did not get a private runtime dir: '$runtime_dir'" ;;
esac
[ ! -e "$runtime_dir" ] || fail "the private runtime dir was left behind: $runtime_dir"
expected="dbus-run-session runtime_dir=$runtime_dir mode=700 servicedirs=0 includes=0
gnome-keyring-daemon --foreground --unlock --components=secrets runtime_dir=$runtime_dir session=unset data_home=$runtime_dir/data password=lpm-ci
command runtime_dir=$runtime_dir bus=unix:path=/fake/bus
gnome-keyring-daemon stopped"
[ "$(cat "$LPM_TEST_LOG")" = "$expected" ] ||
  fail "unexpected call sequence:
$(cat "$LPM_TEST_LOG")"
grep -q 'note: the command exited with status 7; gnome-keyring-daemon still owns org.freedesktop.secrets' <<<"$output" ||
  fail "a failed command didn't report the daemon's state, got: $output"
grep -q 'fake daemon diagnostics' <<<"$output" || fail "a failed command didn't show the daemon's log, got: $output"

# A command that succeeds runs right after registration and gets no report.
reset
output=$(LPM_TEST_REGISTERED_FROM=3 "$helper" true 2>&1) || fail "a passing command failed: $output"
[ -z "$output" ] || fail "a passing command printed: $output"
[ "$(cat "$LPM_TEST_STARTED_POLLS")" -eq 3 ] ||
  fail "expected 3 registration polls once the daemon started, got $(cat "$LPM_TEST_STARTED_POLLS")"
grep -qx 'gnome-keyring-daemon stopped' "$LPM_TEST_LOG" || fail "the daemon wasn't stopped after a passing command"

# A runtime dir whose path needs escaping still makes a valid bus address.
reset
mkdir -p "$fixture/tmp dir & more"
TMPDIR="$fixture/tmp dir & more" LPM_TEST_REGISTERED_FROM=1 "$helper" true >/dev/null 2>&1 ||
  fail "a runtime dir under a path with a space and & failed"
listen=$(cat "$LPM_TEST_LISTEN")
case "$listen" in
  *' '* | *'&'*) fail "the bus address keeps characters it must escape: $listen" ;;
  *'tmp%20dir%20%26%20more'*) ;;
  *) fail "the bus address isn't the escaped runtime dir: $listen" ;;
esac

# When the Secret Service never registers, the helper fails with a clear error
# after the wait, shows the daemon's log, stops it, and never runs the command.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=never LPM_CI_KEYRING_WAIT_SECONDS=2 "$helper" \
  bash -c 'echo "command ran" >> "$LPM_TEST_LOG"' 2>&1) || status=$?
[ "$status" -eq 1 ] || fail "an unregistered Secret Service exited $status, not 1"
grep -q 'did not register org.freedesktop.secrets on the session bus within 2s' <<<"$output" ||
  fail "missing registration error, got: $output"
grep -q 'fake daemon diagnostics' <<<"$output" || fail "the timeout didn't show the daemon's log, got: $output"
! grep -q 'command ran' "$LPM_TEST_LOG" || fail "the command ran without a Secret Service"
grep -qx 'gnome-keyring-daemon stopped' "$LPM_TEST_LOG" || fail "the daemon wasn't stopped after the timeout"
[ "$(cat "$LPM_TEST_POLLS")" -eq 20 ] || fail "expected 20 polls in 2s, got $(cat "$LPM_TEST_POLLS")"
runtime_dir=$(runtime_dir_from_log)
[ -n "$runtime_dir" ] && [ ! -e "$runtime_dir" ] || fail "the private runtime dir was left behind after a failure: '$runtime_dir'"

# A locked default collection fails the run before the command.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=1 LPM_TEST_LOCKED=true "$helper" \
  bash -c 'echo "command ran" >> "$LPM_TEST_LOG"' 2>&1) || status=$?
[ "$status" -eq 1 ] || fail "a locked collection exited $status, not 1"
grep -q 'its default collection is locked or missing' <<<"$output" || fail "missing locked-collection error, got: $output"
! grep -q 'command ran' "$LPM_TEST_LOG" || fail "the command ran against a locked collection"
grep -qx 'gnome-keyring-daemon stopped' "$LPM_TEST_LOG" || fail "the daemon wasn't stopped after a locked collection"

# When the daemon exits before it registers, the helper says so with its exit
# status and log, and never runs the command.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=1 LPM_TEST_DAEMON_EXIT=3 "$helper" \
  bash -c 'echo "command ran" >> "$LPM_TEST_LOG"' 2>&1) || status=$?
[ "$status" -eq 1 ] || fail "a daemon that exited early made the helper exit $status, not 1"
grep -q 'error: gnome-keyring-daemon exited with status 3 before it registered org.freedesktop.secrets' <<<"$output" ||
  fail "missing early-exit error, got: $output"
grep -q 'fake daemon diagnostics' <<<"$output" || fail "the daemon's log was not shown, got: $output"
! grep -q 'command ran' "$LPM_TEST_LOG" || fail "the command ran after the daemon exited"

# When the daemon exits while the command runs, the helper keeps the command's
# exit status and reports the exit with the daemon's status and log: an error
# when the command failed, a warning when it passed.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=1 "$helper" \
  bash -c 'kill -USR1 "$(cat "$LPM_TEST_DAEMON_PID")"; /bin/sleep 1; exit 5' 2>&1) || status=$?
[ "$status" -eq 5 ] || fail "the command's exit status 5 came back as $status"
grep -q 'error: gnome-keyring-daemon exited with status 4 while the command ran' <<<"$output" ||
  fail "missing exit-during-run report, got: $output"
grep -q 'fake daemon diagnostics' <<<"$output" || fail "the daemon's log was not shown, got: $output"
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=1 "$helper" \
  bash -c 'kill -USR1 "$(cat "$LPM_TEST_DAEMON_PID")"; /bin/sleep 1' 2>&1) || status=$?
[ "$status" -eq 0 ] || fail "a passing command came back as $status after the daemon exited"
grep -q 'warning: gnome-keyring-daemon exited with status 4 while the command ran' <<<"$output" ||
  fail "missing warning for a daemon exit under a passing command, got: $output"

# A cancelled helper stops the whole session, command and daemon included,
# and removes its runtime dir.
reset
# shellcheck disable=SC2016
LPM_TEST_REGISTERED_FROM=1 "$helper" bash -c \
  'echo $$ > "$LPM_TEST_LOG.command"; echo "command started" >> "$LPM_TEST_LOG"; exec /bin/sleep 30' \
  >/dev/null 2>&1 &
helper_pid=$!
for _ in $(seq 1 200); do
  grep -q 'command started' "$LPM_TEST_LOG" && break
  /bin/sleep 0.05
done
grep -q 'command started' "$LPM_TEST_LOG" || fail "the command never started"
kill -TERM "$helper_pid"
status=0
wait "$helper_pid" || status=$?
[ "$status" -eq 143 ] || fail "a cancelled helper exited $status, not 143"
runtime_dir=$(runtime_dir_from_log)
[ ! -e "$runtime_dir" ] || fail "a cancelled helper left its runtime dir: $runtime_dir"
daemon_stopped || fail "a cancelled helper left the daemon running"
command_pid=$(cat "$LPM_TEST_LOG.command")
for _ in $(seq 1 40); do
  process_running "$command_pid" || break
  /bin/sleep 0.05
done
! process_running "$command_pid" || fail "a cancelled helper left the command running"
rm -f "$LPM_TEST_LOG.command"

# With no command, it prints usage and starts nothing.
reset
status=0
output=$("$helper" 2>&1) || status=$?
[ "$status" -eq 2 ] || fail "no command exited $status, not 2"
grep -q '^usage: ' <<<"$output" || fail "missing usage, got: $output"
[ ! -s "$LPM_TEST_LOG" ] || fail "started a session without a command: $(cat "$LPM_TEST_LOG")"

echo "with-unlocked-gnome-keyring tests passed"
