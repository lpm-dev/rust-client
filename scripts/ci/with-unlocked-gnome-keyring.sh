#!/bin/bash
# Runs a command on its own D-Bus session bus, against a Secret Service backed
# by an unlocked gnome-keyring login collection.
#
#   scripts/ci/with-unlocked-gnome-keyring.sh cargo test -p lpm-keyring ...
#
# Needs gnome-keyring and dbus-daemon installed.

set -euo pipefail

if [ $# -eq 0 ]; then
  echo "usage: $0 command [args...]" >&2
  exit 2
fi

wait_seconds=${LPM_CI_KEYRING_WAIT_SECONDS:-10}

# A path in D-Bus address form: every byte outside [-0-9A-Za-z_/.] as %XX,
# which also keeps the XML bus config well formed.
dbus_escape() {
  local LC_ALL=C value=$1 escaped='' char i
  for ((i = 0; i < ${#value}; i++)); do
    char=${value:i:1}
    case $char in
      [-0-9A-Za-z_/.]) escaped+=$char ;;
      *) escaped+=$(printf '%s' "$char" | od -An -tx1 | tr -d ' \n' | sed 's/../%&/g') ;;
    esac
  done
  printf '%s' "$escaped"
}

# Whether a child still runs; one that exited but isn't reaped yet doesn't
# count, though kill -0 would still find it.
running() {
  if ! command -v ps >/dev/null; then
    kill -0 "$1" 2>/dev/null
    return
  fi
  local state
  state=$(ps -o stat= -p "$1" 2>/dev/null) || return 1
  [[ -n $state && $state != Z* ]]
}

# Stops the child whose pid the named variable holds: asks it to, kills it if
# it still runs 5 s later, reaps it, and clears the variable. Leaves its exit
# status in $stopped_status.
stop() {
  local name=$1 pid=${!1} attempt
  stopped_status=0
  [ -n "$pid" ] || return 0
  kill -TERM "$pid" 2>/dev/null || true
  for ((attempt = 0; attempt < 50; attempt++)); do
    running "$pid" || break
    /bin/sleep 0.1
  done
  if running "$pid"; then
    kill -KILL "$pid" 2>/dev/null || true
  fi
  wait "$pid" 2>/dev/null || stopped_status=$?
  printf -v "$name" ''
}

# Says that a child the run still needed exited, with its status and log.
report_exit() {
  local level=$1 name=$2 label=$3 log=$4 context=$5
  stop "$name"
  echo "$level: $label exited with status $stopped_status $context" >&2
  cat "$log" >&2 || true
}

# gnome-keyring finds a running daemon through $XDG_RUNTIME_DIR/keyring/control.
# On a runner, /run/user/<uid>/keyring can also be served by the user's systemd
# session once the package enables its socket unit, and the unlock then lands in
# a daemon this bus never sees. A private runtime dir keeps both off that path.
runtime_dir=$(mktemp -d "${TMPDIR:-/tmp}/lpm-keyring.XXXXXXXX")
bus=''
daemon=''
command=''
# shellcheck disable=SC2329 # the EXIT trap runs it
cleanup() {
  # A second signal can't cut this short: the command stops before the
  # daemons it uses, and they stop before their runtime dir goes.
  trap '' HUP INT TERM
  stop command
  stop daemon
  stop bus
  rm -rf "$runtime_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# A bus with no service files can't start a daemon on demand, so a client that
# finds org.freedesktop.secrets unowned gets an error, not a second daemon
# whose collection is locked and needs a prompter the runner doesn't have.
cat > "$runtime_dir/session.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <listen>unix:dir=$(dbus_escape "$runtime_dir")</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
EOF
# The bus prints its address once it listens, and closes the pipe unprinted
# if it exits first.
bus_log=$runtime_dir/dbus-daemon.log
mkfifo "$runtime_dir/bus-address"
dbus-daemon --nofork --config-file="$runtime_dir/session.conf" --print-address=3 \
  3>"$runtime_dir/bus-address" </dev/null >"$bus_log" 2>&1 &
bus=$!
bus_address=''
read_status=0
IFS= read -r -t "$wait_seconds" bus_address <"$runtime_dir/bus-address" || read_status=$?
# bash before 4 returns 1 on a timeout as at the pipe's end, so there a bus
# that still runs is one that timed out.
if [ "$read_status" -gt 128 ] ||
  { [ "$read_status" -ne 0 ] && ((BASH_VERSINFO[0] < 4)) && running "$bus"; }; then
  echo "error: dbus-daemon did not print its address within ${wait_seconds}s" >&2
  stop bus
  cat "$bus_log" >&2 || true
  exit 1
elif [ "$read_status" -ne 0 ] || [ -z "$bus_address" ]; then
  report_exit error bus dbus-daemon "$bus_log" "before it printed its address"
  exit 1
fi
export DBUS_SESSION_BUS_ADDRESS=$bus_address XDG_RUNTIME_DIR=$runtime_dir

# The daemon keeps its keyrings in this run's own data dir, so a login keyring
# left elsewhere with another password can't stay locked, and without
# XDG_SESSION_ID logind can't stop it when the runner's login session closes.
# The keyrings dir has to exist, or gnome-keyring uses ~/.gnome2/keyrings.
# In the foreground it stays this script's child: it registers
# org.freedesktop.secrets itself, and if it exits, its status and log say why.
data_home=$runtime_dir/data
mkdir -p "$data_home/keyrings"
daemon_log=$runtime_dir/gnome-keyring-daemon.log
printf lpm-ci |
  env -u XDG_SESSION_ID XDG_DATA_HOME="$data_home" \
    gnome-keyring-daemon --foreground --unlock --components=secrets >"$daemon_log" 2>&1 &
daemon=$!

secret_service_is_registered() {
  dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
    org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null |
    grep -q 'boolean true'
}

default_collection_is_unlocked() {
  dbus-send --session --print-reply --dest=org.freedesktop.secrets \
    /org/freedesktop/secrets/aliases/default org.freedesktop.DBus.Properties.Get \
    string:org.freedesktop.Secret.Collection string:Locked 2>/dev/null |
    grep -q 'boolean false'
}

attempts=$((wait_seconds * 10))
registered=false
for ((attempt = 0; attempt < attempts; attempt++)); do
  if secret_service_is_registered; then
    registered=true
    break
  fi
  if ! running "$daemon"; then
    report_exit error daemon gnome-keyring-daemon "$daemon_log" "before it registered org.freedesktop.secrets"
    exit 1
  fi
  sleep 0.1
done
if [ "$registered" != true ]; then
  echo "error: gnome-keyring did not register org.freedesktop.secrets on the session bus within ${wait_seconds}s" >&2
  stop daemon
  cat "$daemon_log" >&2 || true
  exit 1
fi
if ! default_collection_is_unlocked; then
  echo "error: gnome-keyring registered org.freedesktop.secrets, but its default collection is locked or missing" >&2
  stop daemon
  cat "$daemon_log" >&2 || true
  exit 1
fi

# The command stays in this script's process group, so it keeps the terminal
# and gets its Ctrl-C itself, and in the background, so a signal sent to this
# script alone stops it too. A background command keeps stdin only when given
# it, and ignores INT and QUIT unless it resets them.
status=0
(
  trap - INT QUIT
  exec "$@"
) <&0 &
command=$!
wait "$command" || status=$?
command=''
if running "$daemon"; then
  if [ "$status" -ne 0 ]; then
    if secret_service_is_registered; then
      owner="still owns"
    else
      owner="no longer owns"
    fi
    echo "note: the command exited with status $status; gnome-keyring-daemon $owner org.freedesktop.secrets. Its log:" >&2
    cat "$daemon_log" >&2 || true
  fi
elif [ "$status" -eq 0 ]; then
  report_exit warning daemon gnome-keyring-daemon "$daemon_log" "while the command ran"
else
  report_exit error daemon gnome-keyring-daemon "$daemon_log" "while the command ran"
fi
exit "$status"
