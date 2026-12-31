#!/bin/sh
# LPM CLI installer
# Usage: curl -fsSL https://raw.githubusercontent.com/lpm-dev/rust-client/main/install.sh | sh
#
# Installs the latest (or requested) LPM CLI binary to ~/.lpm/bin and adds it to PATH.
# Every downloaded byte is verified against a signed SHA256SUMS.txt
# manifest before chmod +x; cosign verify-blob runs opportunistically
# when a cosign binary is on PATH. Set LPM_INSTALL_REQUIRE_SIGSTORE=1 to
# refuse to install unless cosign verifies who published the release.
# Set LPM_INSTALL_INSECURE=1 to skip all integrity checks (NOT
# recommended; emergency-recovery only).
# Set LPM_INSTALL_CHANNEL=nightly to install the latest nightly.
# Set LPM_INSTALL_VERSION=vX.Y.Z to install a specific release tag.
# Set LPM_NO_MENUBAR=1 on macOS to skip starting the menu bar icon and setting Start at login.

set -e

if [ "$(id -u)" = "0" ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  echo "LPM CLI does not support installation through sudo." >&2
  echo "Run the installer without sudo. It installs into your user home directory." >&2
  exit 1
fi

REPO="lpm-dev/rust-client"
INSTALL_DIR="$HOME/.lpm/bin"
LIBEXEC_DIR="$HOME/.lpm/libexec"
BINARY_NAME="lpm"
ALIAS_NAME="lpx"
EXPECTED_APP_NAME="LPM CLI.app"
EXPECTED_BUNDLE_ID="dev.lpm.cli"
EXPECTED_TEAM_ID="823S8YKMRW"
EXPECTED_ACCESS_GROUP="$EXPECTED_TEAM_ID.dev.lpm.vault.shared"
EXPECTED_PROFILE_ACCESS_GROUP="$EXPECTED_TEAM_ID.*"
# A Developer ID Application signature of LPM's team, on code Apple
# notarized. codesign judges `notarized` itself, from the stapled ticket when
# Apple can't be reached.
MACOS_CODE_REQUIREMENT="anchor apple generic and identifier \"$EXPECTED_BUNDLE_ID\" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$EXPECTED_TEAM_ID\" and notarized"
# v0.76.5 is the last signed app bundle that does not declare an icon.
MACOS_ICON_FIRST_VERSION="v0.76.6"
MACOS_BUNDLE=0
LEGACY_MACOS=0

plist_array_contains_exact() {
  plist_values_="$1"
  expected_value_="$2"
  printf '%s\n' "$plist_values_" | awk -v expected="$expected_value_" '
    {
      value = $0
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
      if (value == expected) found = 1
    }
    END { exit(found ? 0 : 1) }
  '
}

# Minimum version this installer is willing to deliver. Raise it after
# each stable release that fixes a security-relevant gap is published,
# never before: a floor above the latest release refuses every install.
# The floor is a downgrade-resistance gate: an attacker who controls the
# GitHub API response (or a downstream mirror) cannot point a fresh
# installer at an old, known-vulnerable release — even one with a valid
# SHA-256 manifest and Sigstore signature (the old release IS
# authentically signed; the floor refuses to install it anyway). It
# can't go below v0.85.0, the first release that can update itself to
# the releases signed from main.
#
# Override only as documented recovery; sets the same signal as
# LPM_INSTALL_INSECURE but scoped to the floor check.
MIN_VERSION="v0.91.0"

# POSIX vX.Y.Z[-prerelease] comparator. As in semver, a prerelease sorts
# before its release, so `v0.91.0-nightly.… < v0.91.0`: a nightly of the
# floor version was built before that release. Two prereleases of the same
# version compare equal. Returns 0 (true) if $1 < $2, non-zero otherwise.
version_lt() {
  v1_=${1#v}; v1_=${v1_%%-*}
  v2_=${2#v}; v2_=${v2_%%-*}
  a1_=$(echo "$v1_" | cut -d. -f1); b1_=$(echo "$v1_" | cut -d. -f2); c1_=$(echo "$v1_" | cut -d. -f3)
  a2_=$(echo "$v2_" | cut -d. -f1); b2_=$(echo "$v2_" | cut -d. -f2); c2_=$(echo "$v2_" | cut -d. -f3)
  a1_=${a1_:-0}; b1_=${b1_:-0}; c1_=${c1_:-0}
  a2_=${a2_:-0}; b2_=${b2_:-0}; c2_=${c2_:-0}
  if [ "$a1_" -lt "$a2_" ]; then return 0; fi
  if [ "$a1_" -gt "$a2_" ]; then return 1; fi
  if [ "$b1_" -lt "$b2_" ]; then return 0; fi
  if [ "$b1_" -gt "$b2_" ]; then return 1; fi
  if [ "$c1_" -lt "$c2_" ]; then return 0; fi
  if [ "$c1_" -gt "$c2_" ]; then return 1; fi
  case "$1" in
    *-*) case "$2" in *-*) return 1 ;; *) return 0 ;; esac ;;
  esac
  return 1
}

# POSIX dotted-numeric macOS version comparator (major.minor.patch).
# Returns 0 (true) if $1 < $2, non-zero otherwise.
macos_version_lt() {
  mv1_major_="${1%%.*}"
  mv1_rest_="${1#"$mv1_major_"}"
  mv1_rest_="${mv1_rest_#.}"
  mv1_minor_="${mv1_rest_%%.*}"
  mv1_rest_="${mv1_rest_#"$mv1_minor_"}"
  mv1_rest_="${mv1_rest_#.}"
  mv1_patch_="${mv1_rest_%%.*}"
  mv2_major_="${2%%.*}"
  mv2_rest_="${2#"$mv2_major_"}"
  mv2_rest_="${mv2_rest_#.}"
  mv2_minor_="${mv2_rest_%%.*}"
  mv2_rest_="${mv2_rest_#"$mv2_minor_"}"
  mv2_rest_="${mv2_rest_#.}"
  mv2_patch_="${mv2_rest_%%.*}"
  mv1_major_="${mv1_major_:-0}"; mv1_minor_="${mv1_minor_:-0}"; mv1_patch_="${mv1_patch_:-0}"
  mv2_major_="${mv2_major_:-0}"; mv2_minor_="${mv2_minor_:-0}"; mv2_patch_="${mv2_patch_:-0}"
  if [ "$mv1_major_" -lt "$mv2_major_" ]; then return 0; fi
  if [ "$mv1_major_" -gt "$mv2_major_" ]; then return 1; fi
  if [ "$mv1_minor_" -lt "$mv2_minor_" ]; then return 0; fi
  if [ "$mv1_minor_" -gt "$mv2_minor_" ]; then return 1; fi
  [ "$mv1_patch_" -lt "$mv2_patch_" ]
}

# Detect platform
OS="$(uname -s)"
ARCH="$(uname -m)"

linux_libc() {
  if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
    echo musl
    return
  fi
  case "$1" in
    x86_64) loader_="/lib/ld-musl-x86_64.so.1" ;;
    aarch64|arm64) loader_="/lib/ld-musl-aarch64.so.1" ;;
    *) loader_="" ;;
  esac
  if [ -n "$loader_" ] && [ -e "$loader_" ]; then
    echo musl
  else
    echo glibc
  fi
}

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) PLATFORM="lpm-darwin-arm64" ;;
      x86_64)        PLATFORM="lpm-darwin-x64" ;;
      *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
    esac
    MACOS_BUNDLE=1
    ;;
  Linux)
    case "$ARCH" in
      aarch64|arm64)
        if [ "$(linux_libc "$ARCH")" = "musl" ]; then
          echo "Unsupported platform: Linux musl ARM64"
          echo "Official musl releases currently support x86_64. Build from source on ARM64."
          exit 1
        fi
        PLATFORM="lpm-linux-arm64"
        ;;
      x86_64)
        if [ "$(linux_libc "$ARCH")" = "musl" ]; then
          PLATFORM="lpm-linux-x64-musl"
        else
          PLATFORM="lpm-linux-x64"
        fi
        ;;
      *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS"
    echo "For Windows, use: npm install -g @lpm-registry/cli"
    exit 1
    ;;
esac

# Require curl up front before any network request so missing curl produces
# an actionable preflight error instead of a misleading manifest-missing error.
if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: 'curl' is required to install LPM CLI, but it is not available on PATH."
  echo "Install curl (e.g. apk add curl / apt-get install curl / brew install curl) and retry."
  exit 1
fi

# Resolve a SHA-256 hasher. macOS ships `shasum -a 256`, Linux ships
# `sha256sum`. Both produce `<hex>  <name>`. Fail-closed when neither
# is available; LPM_INSTALL_INSECURE=1 is the documented escape valve.
if command -v sha256sum >/dev/null 2>&1; then
  SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_TOOL="shasum -a 256"
else
  if [ "${LPM_INSTALL_INSECURE:-0}" = "1" ]; then
    echo "WARN: no sha256sum/shasum on PATH; LPM_INSTALL_INSECURE=1 set, proceeding without integrity check"
    SHA_TOOL=""
  else
    echo "ERROR: neither 'sha256sum' nor 'shasum' is available on PATH"
    echo "       (apt-get install coreutils / brew install coreutils)"
    echo "Cannot verify the LPM download integrity without one of them."
    echo "Emergency workaround: LPM_INSTALL_INSECURE=1 sh install.sh"
    echo "                      (NOT recommended; skips ALL integrity checks)"
    exit 1
  fi
fi

REQUIRE_SIGSTORE="${LPM_INSTALL_REQUIRE_SIGSTORE:-0}"
case "$REQUIRE_SIGSTORE" in
  0|1) ;;
  *)
    echo "ERROR: LPM_INSTALL_REQUIRE_SIGSTORE must be 0 or 1 (got '$REQUIRE_SIGSTORE')"
    exit 1
    ;;
esac
if [ "$REQUIRE_SIGSTORE" = "1" ]; then
  if [ "${LPM_INSTALL_INSECURE:-0}" = "1" ]; then
    echo "ERROR: LPM_INSTALL_REQUIRE_SIGSTORE=1 asks for the signature check that LPM_INSTALL_INSECURE=1 skips."
    echo "       Unset one of them."
    exit 1
  fi
  if ! command -v cosign >/dev/null 2>&1; then
    echo "ERROR: LPM_INSTALL_REQUIRE_SIGSTORE=1 needs cosign on PATH to verify who published the release."
    echo "       Install cosign: https://docs.sigstore.dev/cosign/system_config/installation/"
    exit 1
  fi
fi

# Resolve the API + download endpoints. Tests point both at a local
# http.server on 127.0.0.1; production always uses GitHub. Test overrides
# are loopback-gated — a non-loopback value triggers a hard fail rather
# than silently steering the install at an attacker-controlled host.
# Both env vars are validated UP FRONT (before any curl) so a single
# malicious value is rejected even when the other is unset.
is_loopback_http() {
  case "$1" in
    http://*) loopback_authority=${1#http://} ;;
    *) return 1 ;;
  esac
  loopback_authority=${loopback_authority%%/*}
  # Only the exact host, then an optional all-digit port: anything else, a
  # user-info `@` among it, would let curl reach another host.
  case "$loopback_authority" in
    127.0.0.1*) loopback_port=${loopback_authority#127.0.0.1} ;;
    localhost*) loopback_port=${loopback_authority#localhost} ;;
    '[::1]'*) loopback_port=${loopback_authority#'[::1]'} ;;
    *) return 1 ;;
  esac
  case "$loopback_port" in
    '') return 0 ;;
    :*) loopback_port=${loopback_port#:} ;;
    *) return 1 ;;
  esac
  case "$loopback_port" in
    ''|*[!0123456789]*) return 1 ;;
  esac
}

if [ -n "${LPM_INSTALL_TEST_API_URL:-}" ] && ! is_loopback_http "$LPM_INSTALL_TEST_API_URL"; then
  echo "ERROR: LPM_INSTALL_TEST_API_URL must point at 127.0.0.1 / localhost / [::1] over http"
  exit 1
fi
if [ -n "${LPM_INSTALL_TEST_DOWNLOAD_BASE:-}" ] && ! is_loopback_http "$LPM_INSTALL_TEST_DOWNLOAD_BASE"; then
  echo "ERROR: LPM_INSTALL_TEST_DOWNLOAD_BASE must point at 127.0.0.1 / localhost / [::1] over http"
  exit 1
fi
if [ -n "${LPM_INSTALL_TEST_INTERRUPT_AFTER:-}" ] && { \
   [ -z "${LPM_INSTALL_TEST_API_URL:-}" ] || \
   [ -z "${LPM_INSTALL_TEST_DOWNLOAD_BASE:-}" ]; \
}; then
  echo "ERROR: installer interruption hooks require both loopback test endpoints"
  exit 1
fi

# Every macOS tool below ships with macOS. None may be an xcrun shim such as
# /usr/bin/stapler, which fails on a Mac without Xcode or the Command Line
# Tools, or one of Gatekeeper's assessors (spctl, syspolicy_check), which
# answer from the Mac's security policy and Apple's services.
MACOS_CODESIGN_TOOL="/usr/bin/codesign"
MACOS_DITTO_TOOL="/usr/bin/ditto"
MACOS_OPENSSL_TOOL="/usr/bin/openssl"
MACOS_PLISTBUDDY_TOOL="/usr/libexec/PlistBuddy"
MACOS_SW_VERS_TOOL="/usr/bin/sw_vers"
MACOS_SYSCTL_TOOL="/usr/sbin/sysctl"
MACOS_UNZIP_TOOL="/usr/bin/unzip"

if [ -n "${LPM_INSTALL_TEST_CODESIGN:-}${LPM_INSTALL_TEST_OPENSSL:-}${LPM_INSTALL_TEST_SYSCTL:-}${LPM_INSTALL_TEST_MACOS_VERSION:-}${LPM_INSTALL_TEST_DESKTOP_MENUBAR:-}" ]; then
  if [ "$OS" != "Darwin" ] || \
     [ -z "${LPM_INSTALL_TEST_API_URL:-}" ] || \
     [ -z "${LPM_INSTALL_TEST_DOWNLOAD_BASE:-}" ]; then
    echo "ERROR: macOS tool overrides require both loopback test endpoints on macOS"
    exit 1
  fi
  MACOS_CODESIGN_TOOL="${LPM_INSTALL_TEST_CODESIGN:-$MACOS_CODESIGN_TOOL}"
  MACOS_OPENSSL_TOOL="${LPM_INSTALL_TEST_OPENSSL:-$MACOS_OPENSSL_TOOL}"
  MACOS_SYSCTL_TOOL="${LPM_INSTALL_TEST_SYSCTL:-$MACOS_SYSCTL_TOOL}"
fi

# A Rosetta shell on Apple Silicon reports x86_64 from uname -m. Promote to
# arm64 unless Node.js on PATH is x64, because LPM resolves optional native
# packages for its own build architecture.
if [ "$OS" = "Darwin" ] && [ "$ARCH" = "x86_64" ] && \
   [ "$("$MACOS_SYSCTL_TOOL" -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
  rosetta_node_arch=""
  if command -v node >/dev/null 2>&1; then
    rosetta_node_arch="$(NODE_OPTIONS= node -p 'process.arch' 2>/dev/null || true)"
  fi
  if [ "$rosetta_node_arch" = "x64" ]; then
    echo "Note: Rosetta on Apple Silicon detected, but Node.js on PATH is x64."
    echo "      Installing the Intel (x64) build so native npm packages match Node.js."
    echo "      Switch to an Apple Silicon Node.js build and re-run this installer to move to arm64."
  else
    ARCH="arm64"
    PLATFORM="lpm-darwin-arm64"
    echo "Note: Rosetta on Apple Silicon detected; installing the native Apple Silicon (arm64) build."
  fi
fi

REQUESTED_VERSION="${LPM_INSTALL_VERSION:-}"
RELEASE_COMMIT=""
INSTALL_CHANNEL="${LPM_INSTALL_CHANNEL:-stable}"

case "$INSTALL_CHANNEL" in
  stable|nightly) ;;
  *)
    echo "ERROR: LPM_INSTALL_CHANNEL must be 'stable' or 'nightly' (got '$INSTALL_CHANNEL')"
    exit 1
    ;;
esac

if [ -n "$REQUESTED_VERSION" ]; then
  VERSION="$REQUESTED_VERSION"
  echo "Using requested version $VERSION..."
else
  if [ "$INSTALL_CHANNEL" = "nightly" ]; then
    API_URL="${LPM_INSTALL_TEST_API_URL:-https://registry.npmjs.org/@lpm-registry/cli/nightly}"
    echo "Detecting latest nightly version..."
  else
    API_URL="${LPM_INSTALL_TEST_API_URL:-https://api.github.com/repos/$REPO/releases/latest}"
    echo "Detecting latest stable version..."
  fi
  API_RESPONSE="$(curl -fsSL --max-time 30 "$API_URL")" || {
    echo "Failed to detect latest $INSTALL_CHANNEL version. Check https://github.com/$REPO/releases"
    exit 1
  }
  if [ "$INSTALL_CHANNEL" = "nightly" ]; then
    VERSION=$(printf '%s\n' "$API_RESPONSE" | grep -m 1 '"version"' | sed -E 's/.*"version": *"([^"]+)".*/v\1/')
  else
    VERSION=$(printf '%s\n' "$API_RESPONSE" | grep -m 1 '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')
    # The commit the release was published from; cosign binds the
    # signature to it below.
    RELEASE_COMMIT=$(printf '%s\n' "$API_RESPONSE" | grep -m 1 '"target_commitish"' | sed -E 's/.*"target_commitish": *"([0-9a-f]{40})".*/\1/')
  fi
fi
case "$RELEASE_COMMIT" in
  *[!0-9a-f]*|"") RELEASE_COMMIT="" ;;
esac
[ "${#RELEASE_COMMIT}" -eq 40 ] || RELEASE_COMMIT=""

if [ -z "$VERSION" ]; then
  echo "Failed to detect latest $INSTALL_CHANNEL version. Check https://github.com/$REPO/releases"
  exit 1
fi

if ! printf '%s\n' "$VERSION" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+)(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'; then
  echo "ERROR: detected version '$VERSION' does not match expected vX.Y.Z[-prerelease] format"
  echo "       This is a strong tampering signal — the release registry or a"
  echo "       downstream mirror returned an unexpected version. Refusing to install."
  exit 1
fi

if [ -z "$REQUESTED_VERSION" ]; then
  if [ "$INSTALL_CHANNEL" = "stable" ] && printf '%s\n' "$VERSION" | grep -q -- '-'; then
    echo "ERROR: stable channel returned prerelease version '$VERSION'; refusing to install."
    exit 1
  fi
  if [ "$INSTALL_CHANNEL" = "nightly" ] && ! printf '%s\n' "$VERSION" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-nightly\.[0-9]{8}\.(0|[1-9][0-9]*)\.([0-9a-f]{7,40}|g0[0-9]{6})$'; then
    echo "ERROR: nightly channel returned non-nightly version '$VERSION'; refusing to install."
    exit 1
  fi
fi

RESOLVED_CHANNEL="$INSTALL_CHANNEL"
if [ -n "$REQUESTED_VERSION" ]; then
  case "$VERSION" in
    *-nightly.*) RESOLVED_CHANNEL="nightly" ;;
    *) RESOLVED_CHANNEL="stable" ;;
  esac
fi

# Downgrade gate. An attacker who controls the API response can point
# the installer at an old release that still carries valid SHA-256
# and Sigstore signatures (it IS an authentic release) but predates
# a fix the user is implicitly relying on. The floor refuses anything
# below MIN_VERSION unless the user opts out by name.
if version_lt "$VERSION" "$MIN_VERSION"; then
  if [ "${LPM_INSTALL_MIN_VERSION_OVERRIDE:-0}" = "1" ]; then
    echo "WARN: $VERSION is below the configured minimum $MIN_VERSION."
    echo "      LPM_INSTALL_MIN_VERSION_OVERRIDE=1 set — proceeding anyway."
  elif [ -z "$REQUESTED_VERSION" ] && [ "$INSTALL_CHANNEL" = "nightly" ]; then
    echo "ERROR: The latest nightly, $VERSION, was built before $MIN_VERSION,"
    echo "       the oldest release this installer delivers."
    echo "Install the stable release instead, or try again once the next nightly is published."
    exit 1
  else
    echo "ERROR: detected version $VERSION is below the minimum supported $MIN_VERSION."
    echo ""
    echo "This installer refuses to deliver releases older than $MIN_VERSION because"
    echo "they predate at least one security fix that would otherwise be silently"
    echo "downgraded. If you are recovering from a release-pipeline incident and need"
    echo "an older release on purpose, set LPM_INSTALL_MIN_VERSION_OVERRIDE=1 to bypass"
    echo "(NOT recommended; the download is still verified as usual)."
    echo ""
    echo "If you did NOT expect to land on an old release, treat this as an attack"
    echo "signal and check https://github.com/$REPO/releases directly."
    exit 1
  fi
fi

echo "Installing LPM CLI $VERSION ($RESOLVED_CHANNEL channel) for $OS/$ARCH..."

BASE_URL="${LPM_INSTALL_TEST_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download/$VERSION}"

MANIFEST_URL="$BASE_URL/SHA256SUMS.txt"
BUNDLE_URL="$BASE_URL/SHA256SUMS.txt.sigstore"

# Stage downloads into a temp dir so a failed verification never
# leaves a half-installed binary in $INSTALL_DIR. Cleanup runs on
# any exit shape (success, error, SIGINT) so we don't accumulate
# stragglers when integrity gates trip.
mkdir -p "$INSTALL_DIR"
STAGE_DIR="$(mktemp -d)"
BUNDLE_STAGE_ROOT=""
BUNDLE_TRANSACTION_ACTIVE=0
BUNDLE_ROLLBACK_INCOMPLETE=0
BUNDLE_MOVED_APP=0
BUNDLE_MOVED_LPM=0
BUNDLE_MOVED_LPX=0
BUNDLE_INSTALLED_APP=0
BUNDLE_INSTALLED_LPM=0
BUNDLE_INSTALLED_LPX=0
BUNDLE_STAGED_APP=""
BUNDLE_PREVIOUS_APP=""
BUNDLE_PREVIOUS_LPM=""
BUNDLE_PREVIOUS_LPX=""
BUNDLE_FINAL_APP=""
BUNDLE_FINAL_LPM="$INSTALL_DIR/$BINARY_NAME"
BUNDLE_FINAL_LPX="$INSTALL_DIR/$ALIAS_NAME"
STAGED_BINARY=""

rollback_macos_bundle_transaction() {
  [ "$BUNDLE_TRANSACTION_ACTIVE" = "1" ] || return 0

  # Rollback is single-shot. The EXIT trap must never repeat successful
  # inverse operations after a later inverse fails.
  BUNDLE_TRANSACTION_ACTIVE=0
  rollback_ok=1
  if [ "$BUNDLE_INSTALLED_LPM" = "1" ]; then
    if { [ ! -e "$BUNDLE_FINAL_LPM" ] && [ ! -L "$BUNDLE_FINAL_LPM" ]; } || \
       rm -f "$BUNDLE_FINAL_LPM"; then
      BUNDLE_INSTALLED_LPM=0
    else
      rollback_ok=0
    fi
  fi
  if [ "$BUNDLE_INSTALLED_LPX" = "1" ]; then
    if { [ ! -e "$BUNDLE_FINAL_LPX" ] && [ ! -L "$BUNDLE_FINAL_LPX" ]; } || \
       rm -f "$BUNDLE_FINAL_LPX"; then
      BUNDLE_INSTALLED_LPX=0
    else
      rollback_ok=0
    fi
  fi
  if [ "$BUNDLE_INSTALLED_APP" = "1" ]; then
    if [ ! -e "$BUNDLE_FINAL_APP" ] && [ ! -L "$BUNDLE_FINAL_APP" ]; then
      BUNDLE_INSTALLED_APP=0
    elif { [ -e "$BUNDLE_STAGED_APP" ] || [ -L "$BUNDLE_STAGED_APP" ]; }; then
      rollback_ok=0
    elif mv "$BUNDLE_FINAL_APP" "$BUNDLE_STAGED_APP"; then
      BUNDLE_INSTALLED_APP=0
    else
      rollback_ok=0
    fi
  fi

  if [ "$BUNDLE_MOVED_APP" = "1" ]; then
    if { [ ! -e "$BUNDLE_PREVIOUS_APP" ] && [ ! -L "$BUNDLE_PREVIOUS_APP" ]; } || \
       { [ -e "$BUNDLE_FINAL_APP" ] || [ -L "$BUNDLE_FINAL_APP" ]; }; then
      rollback_ok=0
    elif mv "$BUNDLE_PREVIOUS_APP" "$BUNDLE_FINAL_APP"; then
      BUNDLE_MOVED_APP=0
    else
      rollback_ok=0
    fi
  fi
  if [ "$BUNDLE_MOVED_LPM" = "1" ]; then
    if { [ ! -e "$BUNDLE_PREVIOUS_LPM" ] && [ ! -L "$BUNDLE_PREVIOUS_LPM" ]; } || \
       { [ -e "$BUNDLE_FINAL_LPM" ] || [ -L "$BUNDLE_FINAL_LPM" ]; }; then
      rollback_ok=0
    elif mv "$BUNDLE_PREVIOUS_LPM" "$BUNDLE_FINAL_LPM"; then
      BUNDLE_MOVED_LPM=0
    else
      rollback_ok=0
    fi
  fi
  if [ "$BUNDLE_MOVED_LPX" = "1" ]; then
    if { [ ! -e "$BUNDLE_PREVIOUS_LPX" ] && [ ! -L "$BUNDLE_PREVIOUS_LPX" ]; } || \
       { [ -e "$BUNDLE_FINAL_LPX" ] || [ -L "$BUNDLE_FINAL_LPX" ]; }; then
      rollback_ok=0
    elif mv "$BUNDLE_PREVIOUS_LPX" "$BUNDLE_FINAL_LPX"; then
      BUNDLE_MOVED_LPX=0
    else
      rollback_ok=0
    fi
  fi

  if [ "$rollback_ok" = "1" ]; then
    return 0
  fi

  BUNDLE_ROLLBACK_INCOMPLETE=1
  echo "ERROR: macOS installation rollback was incomplete." >&2
  echo "Rollback data was retained at $BUNDLE_STAGE_ROOT" >&2
  return 1
}

cleanup() {
  rm -rf "$STAGE_DIR"
  if [ -n "$STAGED_BINARY" ]; then
    rm -f "$STAGED_BINARY"
  fi
  if [ -n "$BUNDLE_STAGE_ROOT" ] && [ "$BUNDLE_ROLLBACK_INCOMPLETE" != "1" ]; then
    rm -rf "$BUNDLE_STAGE_ROOT"
  fi
}

on_exit() {
  exit_status=$?
  trap - 0 HUP INT TERM
  if [ "$BUNDLE_TRANSACTION_ACTIVE" = "1" ]; then
    echo "ERROR: macOS installation was interrupted; restoring the previous installation." >&2
    if ! rollback_macos_bundle_transaction; then exit_status=1; fi
  fi
  cleanup
  exit "$exit_status"
}

interrupt_install_test_after() {
  [ "${LPM_INSTALL_TEST_INTERRUPT_AFTER:-}" = "$1" ] || return 0
  kill -TERM "$$"
  exit 1
}

trap on_exit 0
trap 'exit 1' HUP INT TERM
MANIFEST_TMP="$STAGE_DIR/SHA256SUMS.txt"
BUNDLE_TMP="$STAGE_DIR/SHA256SUMS.txt.sigstore"

if [ "${LPM_INSTALL_INSECURE:-0}" = "1" ]; then
  echo "WARN: LPM_INSTALL_INSECURE=1 — skipping ALL integrity checks"
elif [ -n "$SHA_TOOL" ]; then
  echo "Fetching signed checksums manifest..."
  manifest_status=$(curl -sSL --max-time 30 -o "$MANIFEST_TMP" -w '%{http_code}' "$MANIFEST_URL" 2>/dev/null) \
    || manifest_status="no response"
  if [ "$manifest_status" != "200" ]; then
    rm -f "$MANIFEST_TMP"
    if [ "$manifest_status" = "404" ]; then
      echo "ERROR: release $VERSION does not ship a signed checksums manifest"
      echo "       ($MANIFEST_URL is missing)."
      echo "This release predates LPM's signed-install gate. Install manually:"
      echo "  https://github.com/$REPO/releases/$VERSION"
      echo "Or set LPM_INSTALL_INSECURE=1 to skip integrity verification (NOT recommended)."
    else
      echo "ERROR: failed to download the signed checksums manifest for release $VERSION ($manifest_status)."
      echo "       URL: $MANIFEST_URL"
      echo "Check your network connection and retry."
    fi
    exit 1
  fi
  # Without cosign the SHA gate still runs, and the installer says that it
  # couldn't verify who published the release; LPM_INSTALL_REQUIRE_SIGSTORE=1
  # refuses that case instead. With cosign, every release at or above the
  # floor has a bundle to verify.
  bundle_status=$(curl -sSL --max-time 30 -o "$BUNDLE_TMP" -w '%{http_code}' "$BUNDLE_URL" 2>/dev/null) \
    || bundle_status="no response"
  [ "$bundle_status" = "200" ] || rm -f "$BUNDLE_TMP"
  if [ ! -s "$BUNDLE_TMP" ] && { [ "$REQUIRE_SIGSTORE" = "1" ] || command -v cosign >/dev/null 2>&1; }; then
    if [ "$bundle_status" = "404" ] || [ "$bundle_status" = "200" ]; then
      echo "ERROR: release $VERSION has no Sigstore bundle ($BUNDLE_URL),"
      echo "       so cosign can't verify who published it. Refusing to install."
    else
      echo "ERROR: couldn't download the Sigstore bundle of release $VERSION ($bundle_status)."
      echo "       cosign can't verify who published it without it. Try again."
    fi
    exit 1
  fi
fi

# The identities releases are signed with: release.yml in this repository,
# run from main by hand for a stable release, and by the schedule or by hand
# for a nightly. Most stable releases before v0.77.0 were signed from their
# own tag by a tag push, and v0.60.0, v0.61.0 and v0.68.0 from main by hand.
# When the installer looks up the latest stable release itself, the
# signature must also be for the commit that release records. An explicit
# version isn't bound to a commit: a build the release workflow signed for
# that version passes, and the staged check below confirms the version.
verify_manifest_signer() {
  if [ "$RESOLVED_CHANNEL" = "stable" ] && version_lt "$VERSION" "v0.77.0"; then
    signers="refs/tags/$VERSION@push refs/heads/main@workflow_dispatch"
  elif [ "$RESOLVED_CHANNEL" = "stable" ]; then
    signers="refs/heads/main@workflow_dispatch"
  else
    signers="refs/heads/main@schedule refs/heads/main@workflow_dispatch"
  fi
  for signer in $signers; do
    signing_ref=${signer%@*}
    signing_trigger=${signer##*@}
    set -- \
      --bundle "$BUNDLE_TMP" \
      --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@$signing_ref" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      --certificate-github-workflow-repository "$REPO" \
      --certificate-github-workflow-ref "$signing_ref" \
      --certificate-github-workflow-trigger "$signing_trigger"
    if [ -n "$RELEASE_COMMIT" ]; then
      set -- "$@" --certificate-github-workflow-sha "$RELEASE_COMMIT"
    fi
    if cosign verify-blob "$@" "$MANIFEST_TMP" >/dev/null 2>&1; then
      return 0
    fi
  done
  return 1
}

# Refuses $1 unless its SHA-256 is the one the manifest lists for $2.
require_listed_sha() {
  ACTUAL_SHA=$($SHA_TOOL "$1" | awk '{print $1}')
  EXPECTED_SHA=$(awk -v p="$2" '$2 == p { print $1; count++ } END { if (count != 1) exit 1 }' "$MANIFEST_TMP") || EXPECTED_SHA=""
  if [ -z "$EXPECTED_SHA" ]; then
    echo "ERROR: manifest must enumerate $2 exactly once; cannot verify download."
    echo "       This is a release-pipeline bug. Report at https://github.com/$REPO/issues"
    exit 1
  fi
  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "ERROR: SHA-256 mismatch for $2"
    echo "  expected: $EXPECTED_SHA  (from signed manifest)"
    echo "  actual:   $ACTUAL_SHA"
    echo "Refusing to install — this is a strong tampering signal."
    exit 1
  fi
  echo "Verified SHA-256: $ACTUAL_SHA  $2"
}

RELEASE_ASSET="$PLATFORM"
COMPRESSED=0
if [ "$MACOS_BUNDLE" = "1" ]; then
  RELEASE_ASSET="$PLATFORM.zip"
  if [ "${LPM_INSTALL_INSECURE:-0}" != "1" ] && [ -n "$SHA_TOOL" ]; then
    if ! awk -v p="$RELEASE_ASSET" '$2 == p { found=1 } END { exit !found }' "$MANIFEST_TMP"; then
      # Only the final pre-bundle release may use the historical raw asset.
      if [ "$VERSION" = "v0.75.0" ] && \
         awk -v p="$PLATFORM" '$2 == p { found=1 } END { exit !found }' "$MANIFEST_TMP"; then
        RELEASE_ASSET="$PLATFORM"
        LEGACY_MACOS=1
      else
        echo "ERROR: manifest does not enumerate the required $PLATFORM.zip bundle; cannot verify download."
        exit 1
      fi
    fi
  fi
elif [ "${LPM_INSTALL_INSECURE:-0}" != "1" ] && [ -n "$SHA_TOOL" ] && \
     command -v gzip >/dev/null 2>&1 && \
     awk -v p="$PLATFORM.gz" '$2 == p { found=1 } END { exit !found }' "$MANIFEST_TMP"; then
  RELEASE_ASSET="$PLATFORM.gz"
  COMPRESSED=1
fi

URL="$BASE_URL/$RELEASE_ASSET"
DOWNLOAD_TMP="$STAGE_DIR/$RELEASE_ASSET"
if ! curl -fsSL --max-time 300 "$URL" -o "$DOWNLOAD_TMP"; then
  if [ "$MACOS_BUNDLE" = "1" ] && \
     [ "${LPM_INSTALL_INSECURE:-0}" = "1" ] && \
     [ "$VERSION" = "v0.75.0" ]; then
    RELEASE_ASSET="$PLATFORM"
    LEGACY_MACOS=1
    URL="$BASE_URL/$RELEASE_ASSET"
    DOWNLOAD_TMP="$STAGE_DIR/$RELEASE_ASSET"
    curl -fsSL --max-time 300 "$URL" -o "$DOWNLOAD_TMP"
  else
    exit 1
  fi
fi

if [ "${LPM_INSTALL_INSECURE:-0}" = "1" ]; then
  : # already warned above
elif [ -n "$SHA_TOOL" ]; then
  require_listed_sha "$DOWNLOAD_TMP" "$RELEASE_ASSET"

  # Opportunistic Sigstore. `cosign` present + bundle present →
  # fail-closed on rejection. `cosign` absent → SHA-only floor.
  if command -v cosign >/dev/null 2>&1 && [ -s "$BUNDLE_TMP" ]; then
    echo "cosign detected; verifying manifest signature..."
    if [ -z "$REQUESTED_VERSION" ] && [ "$RESOLVED_CHANNEL" = "stable" ] && [ -z "$RELEASE_COMMIT" ]; then
      echo "ERROR: the latest-release lookup doesn't name the commit $VERSION was published from,"
      echo "       so its signature can't be bound to that release. Refusing to install."
      exit 1
    fi
    verify_manifest_signer || {
      echo "ERROR: cosign refused the signature on SHA256SUMS.txt — manifest is not authentically from $REPO release.yml"
      exit 1
    }
    echo "Verified Sigstore signature on manifest (identity-pinned to release.yml)"
  elif [ "$MACOS_BUNDLE" != "1" ] || [ "$LEGACY_MACOS" = "1" ]; then
    # On macOS the Developer ID signature and notarization checks below
    # verify the publisher of an app bundle independently of GitHub.
    echo "Note: the publisher of this release wasn't verified, because cosign isn't installed."
    echo "      The download matches the checksums published with the release."
    echo "      Install cosign to verify the publisher, or set LPM_INSTALL_REQUIRE_SIGSTORE=1"
    echo "      to refuse to install without that check."
  fi
fi

# The binary is unpacked where it will be installed, so the temporary directory
# needs room only for the download. The limit is 256 MiB in the 512-byte units
# POSIX gives ulimit, and 512 MiB in a shell that counts in KiB.
if [ "$COMPRESSED" = "1" ]; then
  STAGED_BINARY=$(mktemp "$INSTALL_DIR/.$BINARY_NAME.new.XXXXXX")
  if ! (ulimit -f 524288 2>/dev/null || :; gzip -d -c "$DOWNLOAD_TMP" > "$STAGED_BINARY"); then
    echo "ERROR: couldn't unpack $RELEASE_ASSET into $INSTALL_DIR."
    exit 1
  fi
  require_listed_sha "$STAGED_BINARY" "$PLATFORM"
fi

# A release's binary must report the version the installer asked for. Its
# first line of --version names the version; an update notice can follow,
# so the check asks for none and reads only that line. The binary runs from
# the install directory, since the temporary directory may be mounted noexec.
require_reported_version() {
  [ "${LPM_INSTALL_INSECURE:-0}" = "1" ] && return 0
  expected_version_line="lpm ${VERSION#v}"
  version_errors="$STAGE_DIR/version-check.err"
  if ! version_output=$(LPM_NO_UPDATE_CHECK=1 "$1" --version 2>"$version_errors") || [ -z "$version_output" ]; then
    echo "ERROR: couldn't run the downloaded binary to check its version:"
    sed -n '1,5s/^/  /p' "$version_errors"
    echo "This can mean the binary doesn't suit this system, or that $2 doesn't allow running programs."
    return 1
  fi
  reported_version_line=$(printf '%s\n' "$version_output" | sed -n 1p)
  if [ "$reported_version_line" != "$expected_version_line" ]; then
    echo "ERROR: the downloaded binary reports '$reported_version_line', but the release is $VERSION."
    echo "Refusing to install a binary from another release."
    return 1
  fi
}

# Validates an app bundle and sets app_cdhash to its code-directory hash. Given
# a bundle validated before and that bundle's hash, the bundle is a copy of it
# and must carry the same code and the same stapled ticket.
validate_macos_bundle() {
  app_bundle="$1"
  app_label="$2"
  validated_bundle="${3:-}"
  validated_cdhash="${4:-}"
  app_contents="$app_bundle/Contents"
  app_executable="$app_contents/MacOS/lpm-rs"
  app_icon="$app_contents/Resources/LPMCLI.icns"
  app_profile="$app_contents/embedded.provisionprofile"
  app_signature="$app_contents/_CodeSignature/CodeResources"
  app_ticket="$app_contents/CodeResources"

  for required_file in \
    "$app_contents/Info.plist" \
    "$app_ticket" \
    "$app_executable" \
    "$app_profile" \
    "$app_signature"
  do
    if [ ! -f "$required_file" ] || [ -L "$required_file" ]; then
      echo "ERROR: $app_label is missing a required regular file: $required_file"
      return 1
    fi
  done

  declared_icon=$("$MACOS_PLISTBUDDY_TOOL" -c 'Print :CFBundleIconFile' "$app_contents/Info.plist" 2>/dev/null || true)
  icon_required=0
  if ! version_lt "$VERSION" "$MACOS_ICON_FIRST_VERSION"; then
    icon_required=1
  fi
  if [ "$icon_required" = "1" ] || [ -n "$declared_icon" ] || [ -e "$app_icon" ] || [ -L "$app_icon" ]; then
    if [ "$declared_icon" != "LPMCLI.icns" ]; then
      echo "ERROR: $app_label must declare LPMCLI.icns as its application icon."
      return 1
    fi
    if [ ! -f "$app_icon" ] || [ -L "$app_icon" ]; then
      echo "ERROR: $app_label is missing its declared regular icon file: $app_icon"
      return 1
    fi
  fi

  unexpected_entries=$(
    cd "$app_bundle" &&
      find . -print | grep -Ev '^(\.|\./Contents|\./Contents/Info\.plist|\./Contents/CodeResources|\./Contents/embedded\.provisionprofile|\./Contents/MacOS|\./Contents/MacOS/lpm-rs|\./Contents/Resources|\./Contents/Resources/LPMCLI\.icns|\./Contents/_CodeSignature|\./Contents/_CodeSignature/CodeResources)$' || true
  )
  if [ -n "$unexpected_entries" ]; then
    echo "ERROR: $app_label contains unexpected entries:"
    printf '%s\n' "$unexpected_entries"
    return 1
  fi
  if find "$app_bundle" -type l -print | grep -q .; then
    echo "ERROR: $app_label contains a symbolic link."
    return 1
  fi
  if find "$app_bundle" ! -type d ! -type f -print | grep -q .; then
    echo "ERROR: $app_label contains an unsupported file type."
    return 1
  fi

  if ! "$MACOS_CODESIGN_TOOL" --verify --strict --verbose=4 -R "=$MACOS_CODE_REQUIREMENT" "$app_bundle"; then
    echo "ERROR: $app_label failed code-signature and notarization validation."
    return 1
  fi
  signature_details=$("$MACOS_CODESIGN_TOOL" -dvvv "$app_bundle" 2>&1) || return 1
  signed_team=$(printf '%s\n' "$signature_details" | sed -n 's/^TeamIdentifier=//p')
  signed_identifier=$(printf '%s\n' "$signature_details" | sed -n 's/^Identifier=//p')
  if [ "$signed_team" != "$EXPECTED_TEAM_ID" ] || [ "$signed_identifier" != "$EXPECTED_BUNDLE_ID" ]; then
    echo "ERROR: $app_label has an unexpected signing identity."
    return 1
  fi
  app_cdhash=$(printf '%s\n' "$signature_details" | sed -n 's/^CDHash=//p')
  if [ -z "$app_cdhash" ]; then
    echo "ERROR: $app_label has no code-directory hash."
    return 1
  fi

  signed_entitlements="$STAGE_DIR/signed-entitlements.plist"
  if ! "$MACOS_CODESIGN_TOOL" -d --entitlements :- "$app_bundle" > "$signed_entitlements" 2>/dev/null; then
    echo "ERROR: $app_label has no readable signed entitlements."
    return 1
  fi
  signed_access_groups=$("$MACOS_PLISTBUDDY_TOOL" -c 'Print :keychain-access-groups' "$signed_entitlements" 2>/dev/null) || return 1
  if ! plist_array_contains_exact "$signed_access_groups" "$EXPECTED_ACCESS_GROUP"; then
    echo "ERROR: $app_label does not have the LPM Vault shared Keychain access group."
    return 1
  fi

  # security cms -D would import the profile's certificates into the default
  # keychain, and fails for an account without one. The profile is a sealed
  # resource of the code signature verified above, so it only needs decoding.
  # macOS's openssl reads OPENSSL_CONF, and with an OpenSSL 3 configuration
  # there it writes nothing yet exits 0.
  profile_plist="$STAGE_DIR/profile.plist"
  rm -f "$profile_plist"
  if ! (unset OPENSSL_CONF; "$MACOS_OPENSSL_TOOL" smime -verify -noverify -nosigs -inform DER -in "$app_profile" -out "$profile_plist" 2>/dev/null) || \
     [ ! -s "$profile_plist" ]; then
    echo "ERROR: $app_label has an unreadable provisioning profile."
    return 1
  fi
  profile_team=$("$MACOS_PLISTBUDDY_TOOL" -c 'Print :TeamIdentifier:0' "$profile_plist" 2>/dev/null) || return 1
  profile_application=$(
    "$MACOS_PLISTBUDDY_TOOL" -c 'Print :Entitlements:com.apple.application-identifier' "$profile_plist" 2>/dev/null ||
      "$MACOS_PLISTBUDDY_TOOL" -c 'Print :Entitlements:application-identifier' "$profile_plist" 2>/dev/null
  ) || return 1
  profile_access_groups=$("$MACOS_PLISTBUDDY_TOOL" -c 'Print :Entitlements:keychain-access-groups' "$profile_plist" 2>/dev/null) || return 1
  if [ "$profile_team" != "$EXPECTED_TEAM_ID" ] || \
     [ "$profile_application" != "$EXPECTED_TEAM_ID.$EXPECTED_BUNDLE_ID" ] || \
     { ! plist_array_contains_exact "$profile_access_groups" "$EXPECTED_ACCESS_GROUP" && \
       ! plist_array_contains_exact "$profile_access_groups" "$EXPECTED_PROFILE_ACCESS_GROUP"; }; then
    echo "ERROR: $app_label provisioning profile does not authorize the shared Keychain contract."
    return 1
  fi

  if [ -n "$validated_bundle" ] && \
     { [ "$app_cdhash" != "$validated_cdhash" ] || \
       ! cmp -s "$validated_bundle/Contents/CodeResources" "$app_ticket"; }; then
    echo "ERROR: $app_label differs from the downloaded bundle that was validated."
    return 1
  fi

  declared_min_macos=$("$MACOS_PLISTBUDDY_TOOL" -c 'Print :LSMinimumSystemVersion' "$app_contents/Info.plist" 2>/dev/null || true)
  if [ -n "$declared_min_macos" ]; then
    case "$declared_min_macos" in
      ''|*[!0-9.]*|.*|*.|*..*)
        echo "ERROR: $app_label declares an invalid LSMinimumSystemVersion ('$declared_min_macos')."
        return 1
        ;;
    esac
    if [ -n "${LPM_INSTALL_TEST_MACOS_VERSION:-}" ]; then
      host_macos_version="$LPM_INSTALL_TEST_MACOS_VERSION"
    elif [ -x "$MACOS_SW_VERS_TOOL" ]; then
      host_macos_version="$(SYSTEM_VERSION_COMPAT=0 "$MACOS_SW_VERS_TOOL" -productVersion 2>/dev/null || true)"
    else
      host_macos_version=""
    fi
    case "$host_macos_version" in
      ''|*[!0-9.]*|.*|*.|*..*)
        echo "ERROR: could not determine macOS version (got '${host_macos_version:-unknown}'); LPM CLI $VERSION requires macOS $declared_min_macos or newer."
        return 1
        ;;
    esac
    if macos_version_lt "$host_macos_version" "$declared_min_macos"; then
      echo "ERROR: LPM CLI $VERSION requires macOS $declared_min_macos or newer (detected macOS $host_macos_version)."
      return 1
    fi
  fi
}

install_macos_bundle() {
  archive="$1"
  archive_entries=$("$MACOS_UNZIP_TOOL" -Z1 "$archive") || {
    echo "ERROR: cannot read the macOS app archive."
    return 1
  }
  if [ -z "$archive_entries" ] || \
     printf '%s\n' "$archive_entries" | grep -Eq '(^/|(^|/)\.\.(/|$)|\\|[[:cntrl:]])'; then
    echo "ERROR: macOS app archive contains an unsafe path."
    return 1
  fi
  if printf '%s\n' "$archive_entries" | grep -Ev '^LPM CLI\.app(/|$)' >/dev/null; then
    echo "ERROR: macOS app archive must contain only $EXPECTED_APP_NAME."
    return 1
  fi

  extracted_root="$STAGE_DIR/extracted"
  mkdir "$extracted_root"
  "$MACOS_DITTO_TOOL" -x -k "$archive" "$extracted_root"
  extracted_app="$extracted_root/$EXPECTED_APP_NAME"
  validate_macos_bundle "$extracted_app" "downloaded $EXPECTED_APP_NAME"
  downloaded_cdhash=$app_cdhash

  mkdir -p "$LIBEXEC_DIR"
  BUNDLE_STAGE_ROOT=$(mktemp -d "$LIBEXEC_DIR/.lpm-install.XXXXXX")
  BUNDLE_STAGED_APP="$BUNDLE_STAGE_ROOT/$EXPECTED_APP_NAME"
  BUNDLE_PREVIOUS_APP="$BUNDLE_STAGE_ROOT/previous-$EXPECTED_APP_NAME"
  BUNDLE_PREVIOUS_LPM="$BUNDLE_STAGE_ROOT/previous-lpm"
  BUNDLE_PREVIOUS_LPX="$BUNDLE_STAGE_ROOT/previous-lpx"
  BUNDLE_FINAL_APP="$LIBEXEC_DIR/$EXPECTED_APP_NAME"
  link_target="../libexec/$EXPECTED_APP_NAME/Contents/MacOS/lpm-rs"
  new_lpm="$BUNDLE_STAGE_ROOT/new-lpm"
  new_lpx="$BUNDLE_STAGE_ROOT/new-lpx"

  "$MACOS_DITTO_TOOL" "$extracted_app" "$BUNDLE_STAGED_APP"
  validate_macos_bundle "$BUNDLE_STAGED_APP" "staged $EXPECTED_APP_NAME" \
    "$extracted_app" "$downloaded_cdhash"
  require_reported_version "$BUNDLE_STAGED_APP/Contents/MacOS/lpm-rs" "$LIBEXEC_DIR" || return 1
  ln -s "$link_target" "$new_lpm"
  ln -s "$link_target" "$new_lpx"

  if [ -d "$INSTALL_DIR/$BINARY_NAME" ] && [ ! -L "$INSTALL_DIR/$BINARY_NAME" ]; then
    echo "ERROR: $INSTALL_DIR/$BINARY_NAME is a directory; refusing to replace it."
    return 1
  fi
  if [ -d "$INSTALL_DIR/$ALIAS_NAME" ] && [ ! -L "$INSTALL_DIR/$ALIAS_NAME" ]; then
    echo "ERROR: $INSTALL_DIR/$ALIAS_NAME is a directory; refusing to replace it."
    return 1
  fi

  BUNDLE_MOVED_APP=0
  BUNDLE_MOVED_LPM=0
  BUNDLE_MOVED_LPX=0
  BUNDLE_INSTALLED_APP=0
  BUNDLE_INSTALLED_LPM=0
  BUNDLE_INSTALLED_LPX=0
  install_ok=1
  BUNDLE_TRANSACTION_ACTIVE=1

  if [ -e "$BUNDLE_FINAL_APP" ] || [ -L "$BUNDLE_FINAL_APP" ]; then
    BUNDLE_MOVED_APP=1
    if mv "$BUNDLE_FINAL_APP" "$BUNDLE_PREVIOUS_APP"; then
      interrupt_install_test_after moved-app
    else
      BUNDLE_MOVED_APP=0
      install_ok=0
    fi
  fi
  if [ "$install_ok" = "1" ] && { [ -e "$INSTALL_DIR/$BINARY_NAME" ] || [ -L "$INSTALL_DIR/$BINARY_NAME" ]; }; then
    BUNDLE_MOVED_LPM=1
    if mv "$BUNDLE_FINAL_LPM" "$BUNDLE_PREVIOUS_LPM"; then
      interrupt_install_test_after moved-lpm
    else
      BUNDLE_MOVED_LPM=0
      install_ok=0
    fi
  fi
  if [ "$install_ok" = "1" ] && { [ -e "$INSTALL_DIR/$ALIAS_NAME" ] || [ -L "$INSTALL_DIR/$ALIAS_NAME" ]; }; then
    BUNDLE_MOVED_LPX=1
    if mv "$BUNDLE_FINAL_LPX" "$BUNDLE_PREVIOUS_LPX"; then
      interrupt_install_test_after moved-lpx
    else
      BUNDLE_MOVED_LPX=0
      install_ok=0
    fi
  fi
  if [ "$install_ok" = "1" ]; then
    BUNDLE_INSTALLED_APP=1
    if mv "$BUNDLE_STAGED_APP" "$BUNDLE_FINAL_APP"; then
      interrupt_install_test_after installed-app
    else
      BUNDLE_INSTALLED_APP=0
      install_ok=0
    fi
  fi
  if [ "$install_ok" = "1" ]; then
    BUNDLE_INSTALLED_LPM=1
    if mv "$new_lpm" "$BUNDLE_FINAL_LPM"; then
      interrupt_install_test_after installed-lpm
    else
      BUNDLE_INSTALLED_LPM=0
      install_ok=0
    fi
  fi
  if [ "$install_ok" = "1" ]; then
    BUNDLE_INSTALLED_LPX=1
    if mv "$new_lpx" "$BUNDLE_FINAL_LPX"; then
      interrupt_install_test_after installed-lpx
    else
      BUNDLE_INSTALLED_LPX=0
      install_ok=0
    fi
  fi
  if [ "$install_ok" = "1" ]; then
    BUNDLE_TRANSACTION_ACTIVE=0
    return 0
  fi

  echo "ERROR: macOS installation failed; restoring the previous installation."
  rollback_macos_bundle_transaction || true
  return 1
}

if [ "$MACOS_BUNDLE" = "1" ] && [ "$LEGACY_MACOS" != "1" ]; then
  install_macos_bundle "$DOWNLOAD_TMP"
else
  if [ -z "$STAGED_BINARY" ]; then
    STAGED_BINARY=$(mktemp "$INSTALL_DIR/.$BINARY_NAME.new.XXXXXX")
    mv "$DOWNLOAD_TMP" "$STAGED_BINARY"
  fi
  # Without "a", the permissions follow the umask, whichever way it was staged.
  chmod '=rwx' "$STAGED_BINARY"
  require_reported_version "$STAGED_BINARY" "$INSTALL_DIR" || exit 1
  mv "$STAGED_BINARY" "$INSTALL_DIR/$BINARY_NAME"
  STAGED_BINARY=""
  ln -sf "$BINARY_NAME" "$INSTALL_DIR/$ALIAS_NAME"
fi

echo "Installed to $INSTALL_DIR/$BINARY_NAME"
echo "Alias installed to $INSTALL_DIR/$ALIAS_NAME"

# Check PATH
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    SHELL_NAME="$(basename "$SHELL")"
    RC_EXTRA=""
    case "$SHELL_NAME" in
      zsh)  RC="$HOME/.zshrc" ;;
      bash)
        if [ "$OS" = "Darwin" ]; then
          if [ -f "$HOME/.bash_profile" ]; then
            RC="$HOME/.bash_profile"
          elif [ -f "$HOME/.bash_login" ]; then
            RC="$HOME/.bash_login"
          elif [ -f "$HOME/.profile" ]; then
            RC="$HOME/.profile"
          else
            RC="$HOME/.bash_profile"
          fi
          if [ -f "$HOME/.bashrc" ]; then
            RC_EXTRA="$HOME/.bashrc"
          fi
        else
          RC="$HOME/.bashrc"
        fi
        ;;
      fish) RC="$HOME/.config/fish/config.fish" ;;
      *)    RC="" ;;
    esac

    if [ -n "$RC" ]; then
      if [ "$SHELL_NAME" = "fish" ]; then
        QUOTED_INSTALL_DIR="$(printf '%s' "$INSTALL_DIR" | sed -e 's/\\/\\\\/g' -e "s/'/\\\\'/g")"
        PATH_LINE="fish_add_path -- '$QUOTED_INSTALL_DIR'"
      else
        QUOTED_INSTALL_DIR="$(printf '%s' "$INSTALL_DIR" | sed "s/'/'\\\\''/g")"
        PATH_LINE="export PATH='$QUOTED_INSTALL_DIR':\"\$PATH\""
      fi
      PATH_UPDATED=0
      append_path_line_to_rc() {
        _rc="$1"
        _line="$2"
        if [ -f "$_rc" ] && grep -Fqx -- "$_line" "$_rc" 2>/dev/null; then
          echo "PATH is already configured in $_rc"
          PATH_UPDATED=1
          return 0
        fi
        if mkdir -p "$(dirname "$_rc")" 2>/dev/null \
          && { [ ! -e "$_rc" ] || [ -w "$_rc" ]; } \
          && ( printf '\n%s\n' "$_line" >> "$_rc" ) 2>/dev/null; then
          echo "Added $INSTALL_DIR to PATH in $_rc"
          PATH_UPDATED=1
          return 0
        fi
        echo "Warning: Could not update $_rc (permission denied or read-only)."
        echo "Add this line to $_rc manually:"
        echo "  $_line"
        return 0
      }

      append_path_line_to_rc "$RC" "$PATH_LINE"
      if [ -n "$RC_EXTRA" ]; then
        append_path_line_to_rc "$RC_EXTRA" "$PATH_LINE"
      fi
      if [ "$PATH_UPDATED" -eq 1 ]; then
        echo "Open a new terminal to use lpm."
      fi
    else
      echo "Add $INSTALL_DIR to your PATH manually."
    fi
    ;;
esac

# On an interactive macOS desktop install, enable Start at login and start the
# menu bar icon quietly (without opening its popover). Skip in CI, over SSH,
# when stdout is not a terminal, or when LPM_NO_MENUBAR=1. Strictly best-effort
# so a headless session, Gatekeeper delay, or older pinned version never fails
# installation.
setup_macos_menubar() {
  [ "$OS" = "Darwin" ] || return 0
  [ "${LPM_NO_MENUBAR:-}" != "1" ] || return 0
  if [ -n "${CI:-}${GITHUB_ACTIONS:-}${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ]; then
    return 0
  fi
  if [ ! -t 1 ] && [ "${LPM_INSTALL_TEST_DESKTOP_MENUBAR:-}" != "1" ]; then
    return 0
  fi

  _menubar_json="$("$INSTALL_DIR/$BINARY_NAME" sessions autostart on --if-unset --start --json </dev/null 2>/dev/null)" || return 0
  _menu_status="$(printf '%s\n' "$_menubar_json" | sed -n '/"menu_status"/{s/.*"menu_status"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p;q;}')"
  case "$_menu_status" in
    started|restarted|already_running)
      echo "Menu bar: LPM is running in your menu bar and set to start at login."
      echo "          Disable anytime: lpm sessions autostart off (or in the menu bar Profile tab)"
      ;;
    deferred_active_tunnels|deferred_unknown_tunnels)
      echo "Menu bar: Set to start at login. Existing menu kept running to preserve active tunnels; run 'lpm sessions' when ready to switch versions."
      echo "          Disable anytime: lpm sessions autostart off (or in the menu bar Profile tab)"
      ;;
    skipped_non_desktop)
      echo "Menu bar: Set to start at login for your next desktop login."
      echo "          Disable anytime: lpm sessions autostart off"
      ;;
    start_failed)
      echo "Menu bar: Set to start at login, but could not launch right now; run 'lpm sessions' to open it."
      echo "          Disable anytime: lpm sessions autostart off"
      ;;
    opted_out)
      ;;
    *)
      if printf '%s\n' "$_menubar_json" | grep -Eq '"enabled"[[:space:]]*:[[:space:]]*true'; then
        echo "Menu bar: Set to start at login."
        echo "          Disable anytime: lpm sessions autostart off"
      fi
      ;;
  esac
}

echo ""
setup_macos_menubar
echo "Done! Run 'lpm --help' to get started."
echo "Login: lpm login"
