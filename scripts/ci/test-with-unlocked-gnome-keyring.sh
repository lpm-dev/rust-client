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
# - dbus-daemon records its runtime dir (its config's dir), the dir's mode,
#   the config's listen address and any service dirs or includes in it, then
#   prints its address to fd 3 and runs until stopped. $LPM_TEST_BUS_EXIT makes
#   it exit before it prints, $LPM_TEST_BUS_SILENT keeps it from printing.
# - gnome-keyring-daemon records its arguments, environment and whether its
#   data dir has a keyrings dir, writes its pid
#   once it has started (never, when $LPM_TEST_DAEMON_EXIT makes it exit at
#   once), runs until stopped, and exits 4 on SIGUSR1.
# - Both take a moment to stop, so a helper that doesn't wait for them misses
#   their "stopped" lines.
# - dbus-send counts every registration poll, and separately those after the
#   daemon started; it reports the Secret Service registered from that
#   second count's $LPM_TEST_REGISTERED_FROM on, and the default collection's
#   Locked property as $LPM_TEST_LOCKED.
cat > "$fixture/bin/dbus-daemon" <<'EOF'
#!/bin/bash
set -euo pipefail
trap '/bin/sleep 0.2; echo "dbus-daemon stopped" >> "$LPM_TEST_LOG"; exit 0' TERM
config=''
for arg; do
  case $arg in
    --nofork | --print-address=3) ;;
    --config-file=*) config=${arg#--config-file=} ;;
    *) echo "fake dbus-daemon: unexpected argument $arg" >&2; exit 64 ;;
  esac
done
[ "$*" = "--nofork --config-file=$config --print-address=3" ] ||
  { echo "fake dbus-daemon: unexpected arguments $*" >&2; exit 64; }
runtime_dir=$(dirname "$config")
mode=$(stat -c %a "$runtime_dir" 2>/dev/null || stat -f %Lp "$runtime_dir")
servicedirs=$(grep -c -i servicedir "$config" || true)
includes=$(grep -c -i '<include' "$config" || true)
sed -n 's|.*<listen>\(.*\)</listen>.*|\1|p' "$config" > "$LPM_TEST_LISTEN"
echo "dbus-daemon runtime_dir=$runtime_dir mode=$mode servicedirs=$servicedirs includes=$includes" >> "$LPM_TEST_LOG"
echo "fake bus diagnostics" >&2
[ -z "${LPM_TEST_BUS_EXIT:-}" ] || exit "$LPM_TEST_BUS_EXIT"
[ -n "${LPM_TEST_BUS_SILENT:-}" ] || echo "unix:path=/fake/bus,guid=0123" >&3
while :; do
  /bin/sleep 1 &
  wait $! || true
done
EOF

cat > "$fixture/bin/gnome-keyring-daemon" <<'EOF'
#!/bin/bash
set -euo pipefail
trap '/bin/sleep 0.2; echo "gnome-keyring-daemon stopped" >> "$LPM_TEST_LOG"; exit 0' TERM
trap 'exit 4' USR1
keyrings=missing
[ ! -d "${XDG_DATA_HOME:-/nonexistent}/keyrings" ] || keyrings=present
echo "gnome-keyring-daemon $* runtime_dir=$XDG_RUNTIME_DIR session=${XDG_SESSION_ID:-unset} data_home=${XDG_DATA_HOME:-unset} keyrings=$keyrings password=$(cat)" >> "$LPM_TEST_LOG"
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
[ "$DBUS_SESSION_BUS_ADDRESS" = unix:path=/fake/bus,guid=0123 ] || exit 1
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
export LPM_TEST_COMMAND_PID="$fixture/command.pid"

reset() {
  rm -f "$LPM_TEST_LOG" "$LPM_TEST_POLLS" "$LPM_TEST_STARTED_POLLS" "$LPM_TEST_DAEMON_PID" \
    "$LPM_TEST_LISTEN" "$LPM_TEST_COMMAND_PID"
  : > "$LPM_TEST_LOG"
  unset LPM_TEST_DAEMON_EXIT LPM_TEST_LOCKED LPM_TEST_BUS_EXIT LPM_TEST_BUS_SILENT
}

runtime_dir_from_log() {
  sed -n 's/^dbus-daemon runtime_dir=\([^ ]*\) .*/\1/p' "$LPM_TEST_LOG"
}

# Whether a process still runs: an exited one nobody has reaped yet, as in a
# container whose init doesn't reap orphans, doesn't count.
process_running() {
  local state
  state=$(ps -o stat= -p "$1" 2>/dev/null) || return 1
  [[ -n $state && $state != Z* ]]
}

# The lines of the log that say a process stopped, in order.
stopped_lines() {
  grep -E '^(command|gnome-keyring-daemon|dbus-daemon) stopped$' "$LPM_TEST_LOG" || true
}

# Starts the helper in the background, in its own process group as a
# terminal's foreground job would be, and waits up to 10 s for the command to
# log "command started".
start_helper() {
  set -m
  LPM_TEST_REGISTERED_FROM=1 "$helper" "$@" >"$fixture/output" 2>&1 &
  helper_pid=$!
  set +m
  local _
  for _ in $(seq 1 200); do
    grep -q 'command started' "$LPM_TEST_LOG" && return 0
    /bin/sleep 0.05
  done
  fail "the command never started: $(cat "$fixture/output")"
}

# The command runs once the Secret Service is registered and its default
# collection unlocked, in the private runtime dir and on a bus that can't start
# a daemon on demand, and its exit status is the helper's. The daemon runs in
# the foreground with its own keyrings dir and no login session, and the helper
# waits for it to stop, then for the bus. A failed command shows the daemon's
# state and log.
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
expected="dbus-daemon runtime_dir=$runtime_dir mode=700 servicedirs=0 includes=0
gnome-keyring-daemon --foreground --unlock --components=secrets runtime_dir=$runtime_dir session=unset data_home=$runtime_dir/data keyrings=present password=lpm-ci
command runtime_dir=$runtime_dir bus=unix:path=/fake/bus,guid=0123
gnome-keyring-daemon stopped
dbus-daemon stopped"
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
[ "$(stopped_lines)" = $'gnome-keyring-daemon stopped\ndbus-daemon stopped' ] ||
  fail "the daemon and then the bus weren't stopped after a passing command: $(cat "$LPM_TEST_LOG")"

# The command reads the helper's stdin.
reset
# shellcheck disable=SC2016
printf 'hello\n' | LPM_TEST_REGISTERED_FROM=1 "$helper" bash -c \
  'read -r line; echo "command read $line" >> "$LPM_TEST_LOG"' >/dev/null 2>&1 ||
  fail "a command reading stdin failed"
grep -qx 'command read hello' "$LPM_TEST_LOG" || fail "the command didn't get the helper's stdin: $(cat "$LPM_TEST_LOG")"

# When the bus exits before it prints its address, the helper says so with its
# status and log, and starts nothing else.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=1 LPM_TEST_BUS_EXIT=6 "$helper" \
  bash -c 'echo "command ran" >> "$LPM_TEST_LOG"' 2>&1) || status=$?
[ "$status" -eq 1 ] || fail "a bus that exited early made the helper exit $status, not 1"
grep -q 'error: dbus-daemon exited with status 6 before it printed its address' <<<"$output" ||
  fail "missing bus early-exit error, got: $output"
grep -q 'fake bus diagnostics' <<<"$output" || fail "the bus's log was not shown, got: $output"
! grep -q -e 'command ran' -e '^gnome-keyring-daemon' "$LPM_TEST_LOG" ||
  fail "the helper went on without a bus: $(cat "$LPM_TEST_LOG")"
runtime_dir=$(runtime_dir_from_log)
[ -n "$runtime_dir" ] && [ ! -e "$runtime_dir" ] || fail "the runtime dir was left behind after a bus failure: '$runtime_dir'"

# When the bus never prints its address, the helper stops it after the wait.
reset
status=0
# shellcheck disable=SC2016
output=$(LPM_TEST_REGISTERED_FROM=1 LPM_TEST_BUS_SILENT=1 LPM_CI_KEYRING_WAIT_SECONDS=1 "$helper" \
  bash -c 'echo "command ran" >> "$LPM_TEST_LOG"' 2>&1) || status=$?
[ "$status" -eq 1 ] || fail "a silent bus made the helper exit $status, not 1"
grep -q 'error: dbus-daemon did not print its address within 1s' <<<"$output" ||
  fail "missing bus timeout error, got: $output"
grep -q 'fake bus diagnostics' <<<"$output" || fail "the bus's log was not shown after its timeout, got: $output"
[ "$(stopped_lines)" = 'dbus-daemon stopped' ] || fail "the silent bus wasn't stopped: $(cat "$LPM_TEST_LOG")"
! grep -q 'command ran' "$LPM_TEST_LOG" || fail "the command ran without a bus"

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
[ "$(stopped_lines)" = $'gnome-keyring-daemon stopped\ndbus-daemon stopped' ] ||
  fail "the daemon and the bus weren't stopped after the timeout: $(cat "$LPM_TEST_LOG")"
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
[ "$(stopped_lines)" = $'gnome-keyring-daemon stopped\ndbus-daemon stopped' ] ||
  fail "the daemon and the bus weren't stopped after a locked collection: $(cat "$LPM_TEST_LOG")"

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

# A helper sent TERM stops the command, then the daemon, then the bus, and
# removes its runtime dir, well before the command would have finished.
reset
SECONDS=0
# shellcheck disable=SC2016
start_helper bash -c 'trap '\''kill $sleeper; echo "command stopped" >> "$LPM_TEST_LOG"; exit 143'\'' TERM
  echo "command started" >> "$LPM_TEST_LOG"; /bin/sleep 30 & sleeper=$!; wait $sleeper
  echo "command finished" >> "$LPM_TEST_LOG"'
kill -TERM "$helper_pid"
status=0
wait "$helper_pid" || status=$?
[ "$status" -eq 143 ] || fail "a cancelled helper exited $status, not 143"
[ "$SECONDS" -lt 10 ] || fail "a cancelled helper took ${SECONDS}s to stop"
[ "$(stopped_lines)" = $'command stopped\ngnome-keyring-daemon stopped\ndbus-daemon stopped' ] ||
  fail "a cancelled helper didn't stop the command, the daemon and the bus in order: $(cat "$LPM_TEST_LOG")"
! grep -q 'command finished' "$LPM_TEST_LOG" || fail "a cancelled helper let the command finish"
runtime_dir=$(runtime_dir_from_log)
[ ! -e "$runtime_dir" ] || fail "a cancelled helper left its runtime dir: $runtime_dir"

# A command that ignores TERM is killed 5 s later, before the daemon stops.
reset
SECONDS=0
# shellcheck disable=SC2016
start_helper bash -c 'echo $$ > "$LPM_TEST_COMMAND_PID"; trap "" TERM
  echo "command started" >> "$LPM_TEST_LOG"; exec /bin/sleep 30'
kill -TERM "$helper_pid"
status=0
wait "$helper_pid" || status=$?
[ "$status" -eq 143 ] || fail "a helper whose command ignores TERM exited $status, not 143"
[ "$SECONDS" -ge 4 ] && [ "$SECONDS" -lt 10 ] ||
  fail "a command that ignores TERM was stopped after ${SECONDS}s, not about 5"
! process_running "$(cat "$LPM_TEST_COMMAND_PID")" || fail "a command that ignores TERM outlived the helper"
[ "$(stopped_lines)" = $'gnome-keyring-daemon stopped\ndbus-daemon stopped' ] ||
  fail "the daemons weren't stopped after a command that ignores TERM: $(cat "$LPM_TEST_LOG")"

# Ctrl-C reaches the command itself, as it would without the helper, and the
# helper then stops the daemon and the bus. bash before 5, like macOS's
# /bin/bash 3.2, can't undo the INT a background command starts ignoring.
if [ "$(/bin/bash -c 'echo "${BASH_VERSINFO[0]}"')" -ge 5 ]; then
  reset
  # shellcheck disable=SC2016
  start_helper bash -c 'trap '\''kill $sleeper; echo "command got INT" >> "$LPM_TEST_LOG"; exit 130'\'' INT
    echo "command started" >> "$LPM_TEST_LOG"; /bin/sleep 30 & sleeper=$!; wait $sleeper'
  kill -INT -- "-$helper_pid"
  status=0
  wait "$helper_pid" || status=$?
  [ "$status" -eq 130 ] || fail "a helper interrupted with Ctrl-C exited $status, not 130"
  grep -qx 'command got INT' "$LPM_TEST_LOG" || fail "Ctrl-C didn't reach the command: $(cat "$LPM_TEST_LOG")"
  [ "$(stopped_lines)" = $'gnome-keyring-daemon stopped\ndbus-daemon stopped' ] ||
    fail "Ctrl-C didn't stop the daemon and then the bus: $(cat "$LPM_TEST_LOG")"
  runtime_dir=$(runtime_dir_from_log)
  [ ! -e "$runtime_dir" ] || fail "Ctrl-C left the runtime dir: $runtime_dir"
fi

# With no command, it prints usage and starts nothing.
reset
status=0
output=$("$helper" 2>&1) || status=$?
[ "$status" -eq 2 ] || fail "no command exited $status, not 2"
grep -q '^usage: ' <<<"$output" || fail "missing usage, got: $output"
[ ! -s "$LPM_TEST_LOG" ] || fail "started a session without a command: $(cat "$LPM_TEST_LOG")"

echo "with-unlocked-gnome-keyring tests passed"
