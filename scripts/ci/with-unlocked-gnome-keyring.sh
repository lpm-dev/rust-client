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

if [ "${1:-}" != "--in-session" ]; then
  [ $# -gt 0 ] || usage
  # gnome-keyring finds a running daemon through $XDG_RUNTIME_DIR/keyring/control.
  # On a runner, /run/user/<uid>/keyring can also be served by the user's systemd
  # session once the package enables its socket unit, and the unlock then lands in
  # a daemon this bus never sees. A private runtime dir keeps both off that path.
  runtime_dir=$(mktemp -d)
  trap 'rm -rf "$runtime_dir"' EXIT
  # A bus with no service files can't start a daemon on demand, so a client that
  # finds org.freedesktop.secrets unowned gets an error, not a second daemon
  # whose collection is locked and needs a prompter the runner doesn't have.
  cat > "$runtime_dir/session.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir=$runtime_dir</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
EOF
  status=0
  XDG_RUNTIME_DIR=$runtime_dir dbus-run-session --config-file="$runtime_dir/session.conf" -- \
    "$BASH" "$0" --in-session "$@" || status=$?
  exit "$status"
fi
shift
[ $# -gt 0 ] || usage

# In the foreground the daemon stays this script's child: it registers
# org.freedesktop.secrets itself, and if it exits, its status and log say why.
daemon_log=$XDG_RUNTIME_DIR/gnome-keyring-daemon.log
printf lpm-ci | gnome-keyring-daemon --foreground --unlock --components=secrets >"$daemon_log" 2>&1 &
daemon=$!

report_daemon_exit() {
  local daemon_status=0
  wait "$daemon" || daemon_status=$?
  echo "error: gnome-keyring-daemon exited with status $daemon_status $1" >&2
  cat "$daemon_log" >&2 || true
}

secret_service_is_registered() {
  dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
    org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null |
    grep -q 'boolean true'
}

attempts=$((wait_seconds * 10))
registered=false
for ((attempt = 0; attempt < attempts; attempt++)); do
  if secret_service_is_registered; then
    registered=true
    break
  fi
  if ! kill -0 "$daemon" 2>/dev/null; then
    report_daemon_exit "before it registered org.freedesktop.secrets"
    exit 1
  fi
  sleep 0.1
done
if [ "$registered" != true ]; then
  echo "error: gnome-keyring did not register org.freedesktop.secrets on the session bus within ${wait_seconds}s" >&2
  kill "$daemon" 2>/dev/null || true
  wait "$daemon" 2>/dev/null || true
  cat "$daemon_log" >&2 || true
  exit 1
fi

status=0
"$@" || status=$?
if kill -0 "$daemon" 2>/dev/null; then
  kill "$daemon"
  wait "$daemon" 2>/dev/null || true
else
  report_daemon_exit "while the command ran"
fi
exit "$status"
