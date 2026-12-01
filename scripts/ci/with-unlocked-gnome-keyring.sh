#!/bin/bash
# Runs a command on its own D-Bus session bus, against a Secret Service backed
# by an unlocked gnome-keyring login collection.
#
#   scripts/ci/with-unlocked-gnome-keyring.sh cargo test -p lpm-keyring ...
#
# Needs gnome-keyring and dbus-daemon installed.

set -euo pipefail

usage() {
  echo "usage: $0 command [args...]" >&2
  exit 2
}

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

if [ "${1:-}" != "--in-session" ]; then
  [ $# -gt 0 ] || usage
  # gnome-keyring finds a running daemon through $XDG_RUNTIME_DIR/keyring/control.
  # On a runner, /run/user/<uid>/keyring can also be served by the user's systemd
  # session once the package enables its socket unit, and the unlock then lands in
  # a daemon this bus never sees. A private runtime dir keeps both off that path.
  runtime_dir=$(mktemp -d "${TMPDIR:-/tmp}/lpm-keyring.XXXXXXXX")
  session=''
  # shellcheck disable=SC2329 # the EXIT trap runs it
  cleanup() {
    # A cancelled run stops the whole session, the daemon and the command
    # included, before its runtime dir goes.
    if [ -n "$session" ]; then
      kill -TERM -- "-$session" 2>/dev/null || true
      wait "$session" 2>/dev/null || true
    fi
    rm -rf "$runtime_dir"
  }
  trap cleanup EXIT
  trap 'exit 143' TERM
  trap 'exit 130' INT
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
  # Its own process group lets a cancellation stop the session as a whole.
  set -m
  XDG_RUNTIME_DIR=$runtime_dir dbus-run-session --config-file="$runtime_dir/session.conf" -- \
    "$BASH" "$0" --in-session "$@" &
  session=$!
  set +m
  status=0
  wait "$session" || status=$?
  session=''
  exit "$status"
fi
shift
[ $# -gt 0 ] || usage

# The daemon keeps its keyrings in this run's own data dir, so a login keyring
# left elsewhere with another password can't stay locked, and without
# XDG_SESSION_ID logind can't stop it when the runner's login session closes.
# In the foreground it stays this script's child: it registers
# org.freedesktop.secrets itself, and if it exits, its status and log say why.
data_home=$XDG_RUNTIME_DIR/data
mkdir -p "$data_home"
daemon_log=$XDG_RUNTIME_DIR/gnome-keyring-daemon.log
printf lpm-ci |
  env -u XDG_SESSION_ID XDG_DATA_HOME="$data_home" \
    gnome-keyring-daemon --foreground --unlock --components=secrets >"$daemon_log" 2>&1 &
daemon=$!

# Whether the daemon still runs; an exited daemon its parent hasn't reaped yet
# doesn't count, though kill -0 would still find it.
daemon_running() {
  if ! command -v ps >/dev/null; then
    kill -0 "$daemon" 2>/dev/null
    return
  fi
  local state
  state=$(ps -o stat= -p "$daemon" 2>/dev/null) || return 1
  [[ -n $state && $state != Z* ]]
}

# Asks the daemon to stop, and kills it if it still runs 5 s later.
stop_daemon() {
  kill "$daemon" 2>/dev/null || true
  local attempt
  for ((attempt = 0; attempt < 50; attempt++)); do
    daemon_running || break
    /bin/sleep 0.1
  done
  if daemon_running; then
    kill -KILL "$daemon" 2>/dev/null || true
  fi
  wait "$daemon" 2>/dev/null || true
}

report_daemon_exit() {
  local level=$1 context=$2 daemon_status=0
  wait "$daemon" || daemon_status=$?
  echo "$level: gnome-keyring-daemon exited with status $daemon_status $context" >&2
  cat "$daemon_log" >&2 || true
}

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
  if ! daemon_running; then
    report_daemon_exit error "before it registered org.freedesktop.secrets"
    exit 1
  fi
  sleep 0.1
done
if [ "$registered" != true ]; then
  echo "error: gnome-keyring did not register org.freedesktop.secrets on the session bus within ${wait_seconds}s" >&2
  stop_daemon
  cat "$daemon_log" >&2 || true
  exit 1
fi
if ! default_collection_is_unlocked; then
  echo "error: gnome-keyring registered org.freedesktop.secrets, but its default collection is locked or missing" >&2
  stop_daemon
  cat "$daemon_log" >&2 || true
  exit 1
fi

status=0
"$@" || status=$?
if daemon_running; then
  if [ "$status" -ne 0 ]; then
    if secret_service_is_registered; then
      owner="still owns"
    else
      owner="no longer owns"
    fi
    echo "note: the command exited with status $status; gnome-keyring-daemon $owner org.freedesktop.secrets. Its log:" >&2
    cat "$daemon_log" >&2 || true
  fi
  stop_daemon
elif [ "$status" -eq 0 ]; then
  report_daemon_exit warning "while the command ran"
else
  report_daemon_exit error "while the command ran"
fi
exit "$status"
