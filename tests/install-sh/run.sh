#!/bin/sh
# Test harness for install.sh.
#
# Covers:
#   - syntax check (`sh -n`)
#   - fail-closed when SHA tools missing (no LPM_INSTALL_INSECURE)
#   - LPM_INSTALL_INSECURE=1 opt-out succeeds without integrity gate
#   - LPM_INSTALL_TEST_API_URL / _DOWNLOAD_BASE loopback enforcement
#   - happy path (manifest + binary match, no cosign on PATH), with a
#     notice on Linux that the publisher wasn't verified
#   - security floor refuses older releases before any download
#   - LPM_INSTALL_REQUIRE_SIGSTORE=1 refuses installs cosign can't verify
#   - a binary that reports another version is refused before install
#   - nightly channel lookup and strict stable/nightly separation
#   - explicit LPM_INSTALL_VERSION path (no latest-release API fetch)
#   - explicit installation of a signed pre-icon macOS bundle
#   - manifest 404 (release predates signed-install gate)
#   - bundle 404 (manifest present, bundle missing → SHA gate only)
#   - SHA mismatch (manifest declares one SHA, binary has another)
#   - missing platform entry in manifest
#   - insecure opt-out bypasses missing-manifest gate
#
# Drives install.sh against a `serve.py` http.server on 127.0.0.1, with
# the LPM_INSTALL_TEST_API_URL and LPM_INSTALL_TEST_DOWNLOAD_BASE env
# vars steering all production endpoints at the local fixture server.
#
# Cosign is detected by install.sh via `command -v cosign`. These tests
# do NOT install cosign — the cosign branch in install.sh is opportunistic
# and a missing-cosign happy path is the realistic CI shape. Tests that
# need the cosign branch plant a stub binary onto PATH.
#
# Run from anywhere: `sh tests/install-sh/run.sh`.

set -e
unset SUDO_USER
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
SERVE_PY="$SCRIPT_DIR/serve.py"
FIXTURE_VERSION="v0.91.0"
NIGHTLY_VERSION="v0.92.0-nightly.20261226.42.d82ceea"
LEADING_ZERO_NIGHTLY_VERSION="v0.92.0-nightly.20261226.43.g0123456"

if [ ! -f "$INSTALL_SH" ]; then
  echo "FAIL: install.sh not found at $INSTALL_SH" >&2
  exit 1
fi

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

# ── Platform detection — match what install.sh detects on this host ──
case "$(uname -s)" in
  Darwin)
    case "$(uname -m)" in
      arm64|aarch64) PLATFORM="lpm-darwin-arm64" ;;
      x86_64)
        PLATFORM="lpm-darwin-x64"
        if [ "$(/usr/sbin/sysctl -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
          host_node_arch=""
          if command -v node >/dev/null 2>&1; then
            host_node_arch="$(NODE_OPTIONS= node -p 'process.arch' 2>/dev/null || true)"
          fi
          if [ "$host_node_arch" != "x64" ]; then
            PLATFORM="lpm-darwin-arm64"
          fi
        fi
        ;;
      *) fail "unsupported macOS arch $(uname -m) — extend the harness" ;;
    esac ;;
  Linux)
    case "$(uname -m)" in
      aarch64|arm64) PLATFORM="lpm-linux-arm64" ;;
      x86_64)
        if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
          PLATFORM="lpm-linux-x64-musl"
        else
          PLATFORM="lpm-linux-x64"
        fi
        ;;
      *) fail "unsupported Linux arch $(uname -m) — extend the harness" ;;
    esac ;;
  *) fail "unsupported OS $(uname -s) — install.sh tests run on macOS/Linux only" ;;
esac

HOST_OS="$(uname -s)"
if [ "$HOST_OS" = "Darwin" ]; then
  RELEASE_ASSET="$PLATFORM.zip"
else
  RELEASE_ASSET="$PLATFORM"
fi

# ── SHA hasher — same selection install.sh would make ──
if command -v sha256sum >/dev/null 2>&1; then SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then SHA_TOOL="shasum -a 256"
else fail "neither sha256sum nor shasum is available on the harness runner"
fi

# ── Helpers ─────────────────────────────────────────────────────────

# Pick a free localhost port. Uses python so we don't depend on any
# specific netstat / ss flag set.
free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

# Start serve.py against a fixture dir. Sets globals SERVER_PID and
# SERVER_PORT. The caller is expected to call stop_server in a trap or
# at end of the test case.
start_server() {
  fixture_dir="$1"
  SERVER_PORT="$(free_port)"
  python3 "$SERVE_PY" "$fixture_dir" "$SERVER_PORT" >/dev/null 2>&1 &
  SERVER_PID=$!
  # Poll for the server. A 404 on `/__nope__` is the success signal
  # because it means the listener is accepting TCP connections and
  # speaking HTTP. We curl -o /dev/null with everything silenced and
  # let `curl --head` return 0 on any HTTP response (success OR 404),
  # which is exactly what we want here.
  i=0
  while [ $i -lt 30 ]; do
    if curl -s -o /dev/null --head -m 1 "http://127.0.0.1:$SERVER_PORT/__nope__" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  fail "server on :$SERVER_PORT did not come up in 3s"
}

stop_server() {
  if [ -n "${SERVER_PID:-}" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi
}

# Build the canonical happy-path fixture: a placeholder binary, its
# SHA-256, and a SHA256SUMS.txt + dummy bundle. Returns the fixture
# dir via FIXTURE_DIR.
make_happy_fixture() {
  FIXTURE_DIR="$(mktemp -d)"
  # API response — install.sh extracts `tag_name` via grep+sed.
  printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$FIXTURE_DIR/api.json"
  # Placeholder binary at the path install.sh expects after the
  # `$VERSION` is substituted. install.sh's $BASE_URL is the override,
  # so the path is `<base>/$PLATFORM` (NO $VERSION segment).
  write_release_asset "$FIXTURE_DIR" 'happy-fixture-binary-bytes'
  bin_sha="$($SHA_TOOL "$FIXTURE_DIR/$RELEASE_ASSET" | awk '{print $1}')"
  printf '%s  %s\n' "$bin_sha" "$RELEASE_ASSET" > "$FIXTURE_DIR/SHA256SUMS.txt"
  # Dummy bundle. cosign isn't on PATH during these tests; the file's
  # presence just exercises the bundle-fetch step.
  printf 'dummy-sigstore-bundle' > "$FIXTURE_DIR/SHA256SUMS.txt.sigstore"
}

# A release executable is a script that reports `lpm <version>` the way
# the real binary does. The marker line keeps each fixture's bytes distinct.
fixture_executable() {
  printf '#!/bin/sh\n# %s\necho '"'"'lpm %s'"'"'\n' "$1" "${2#v}"
}

write_release_asset() {
  destination_dir="$1"
  executable_bytes="$2"
  include_macos_icon="${3:-1}"
  reported_version="${4:-$FIXTURE_VERSION}"
  min_macos="${5:-15.0}"
  if [ "$HOST_OS" != "Darwin" ]; then
    fixture_executable "$executable_bytes" "$reported_version" > "$destination_dir/$RELEASE_ASSET"
    LAST_FIXTURE_EXECUTABLE="$destination_dir/$RELEASE_ASSET"
    return
  fi

  fixture_bundle_root="$destination_dir/.bundle-fixture"
  fixture_app="$fixture_bundle_root/LPM CLI.app"
  mkdir -p "$fixture_app/Contents/MacOS" "$fixture_app/Contents/Resources" "$fixture_app/Contents/_CodeSignature"
  fixture_executable "$executable_bytes" "$reported_version" > "$fixture_app/Contents/MacOS/lpm-rs"
  chmod 755 "$fixture_app/Contents/MacOS/lpm-rs"
  if [ "$include_macos_icon" = "1" ]; then
    printf '<plist><dict><key>CFBundleIdentifier</key><string>dev.lpm.cli</string><key>CFBundleIconFile</key><string>LPMCLI.icns</string><key>LSMinimumSystemVersion</key><string>%s</string></dict></plist>\n' "$min_macos" \
      > "$fixture_app/Contents/Info.plist"
  else
    printf '<plist><dict><key>CFBundleIdentifier</key><string>dev.lpm.cli</string><key>LSMinimumSystemVersion</key><string>%s</string></dict></plist>\n' "$min_macos" \
      > "$fixture_app/Contents/Info.plist"
  fi
  printf 'fixture-profile' > "$fixture_app/Contents/embedded.provisionprofile"
  printf 'fixture-notarization-ticket' > "$fixture_app/Contents/CodeResources"
  if [ "$include_macos_icon" = "1" ]; then
    printf 'fixture-icon' > "$fixture_app/Contents/Resources/LPMCLI.icns"
  fi
  printf 'fixture-signature' > "$fixture_app/Contents/_CodeSignature/CodeResources"
  ditto -c -k --keepParent "$fixture_app" "$destination_dir/$RELEASE_ASSET"
  LAST_FIXTURE_EXECUTABLE="$fixture_app/Contents/MacOS/lpm-rs"
}

# Write a release asset that reports `version`, its manifest entry, and a
# placeholder Sigstore bundle.
write_signed_release() {
  write_release_asset "$1" "$2" "${4:-1}" "$3"
  signed_release_sha="$($SHA_TOOL "$1/$RELEASE_ASSET" | awk '{print $1}')"
  printf '%s  %s\n' "$signed_release_sha" "$RELEASE_ASSET" > "$1/SHA256SUMS.txt"
  printf 'dummy-sigstore-bundle' > "$1/SHA256SUMS.txt.sigstore"
}

# Build a controlled PATH that has the essentials install.sh needs
# (sh, curl, sha256sum / shasum, etc.) but excludes cosign — every
# harness case below is the "no cosign on PATH" scenario per the
# top-of-file note. Setting CLEAN_PATH to a prepared dir of symlinks
# avoids inheriting the dev machine's cosign / brew layout.
build_clean_path() {
  CLEAN_PATH_DIR="$(mktemp -d)"
  # Tools install.sh shells out to during the integrity flow.
  for tool in sh id uname mktemp rm basename dirname grep awk curl sed cat tr cut chmod mv mkdir ln find readlink cp cmp sleep; do
    src="$(command -v "$tool" 2>/dev/null || true)"
    if [ -n "$src" ]; then
      ln -s "$src" "$CLEAN_PATH_DIR/$tool"
    fi
  done
  # Hasher — both shapes accepted; install.sh detects whichever it finds.
  if command -v sha256sum >/dev/null 2>&1; then
    ln -s "$(command -v sha256sum)" "$CLEAN_PATH_DIR/sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    ln -s "$(command -v shasum)" "$CLEAN_PATH_DIR/shasum"
  fi
  if [ "$(PATH="$CLEAN_PATH_DIR" uname -s)" = "Darwin" ]; then
    ln -s "$(command -v ditto)" "$CLEAN_PATH_DIR/ditto"
    ln -s "$(command -v unzip)" "$CLEAN_PATH_DIR/unzip"
    # Verifying fails as for code that isn't LPM's notarized Developer ID
    # code unless install.sh passes LPM's exact requirement, or when
    # $LPM_TEST_TOOL_STATE/unsatisfied-requirement exists. A staged copy
    # reports the CDHash in staged-cdhash and has its stapled ticket replaced
    # when tamper-staged-ticket exists.
    cat > "$CLEAN_PATH_DIR/codesign" <<'EOF'
#!/bin/sh
for bundle in "$@"; do :; done
staged_override() {
  case "$bundle" in
    */.lpm-install.*/*) [ -n "${LPM_TEST_TOOL_STATE:-}" ] && [ -e "$LPM_TEST_TOOL_STATE/$1" ] ;;
    *) return 1 ;;
  esac
}
case " $* " in
  *" --verify "*)
    expected_requirement='=anchor apple generic and identifier "dev.lpm.cli" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "823S8YKMRW" and notarized'
    requirement=""
    previous=""
    for argument in "$@"; do
      [ "$previous" = -R ] && requirement="$argument"
      previous="$argument"
    done
    if [ "$requirement" != "$expected_requirement" ] || \
       { [ -n "${LPM_TEST_TOOL_STATE:-}" ] && [ -e "$LPM_TEST_TOOL_STATE/unsatisfied-requirement" ]; }; then
      echo "$bundle: code failed to satisfy specified code requirement(s)" >&2
      exit 3
    fi
    if staged_override tamper-staged-ticket; then
      printf 'replaced-notarization-ticket' > "$bundle/Contents/CodeResources"
    fi
    ;;
  *" --entitlements "*)
    printf '%s\n' '<?xml version="1.0"?><plist><dict><key>keychain-access-groups</key><array><string>823S8YKMRW.dev.lpm.vault.shared</string></array></dict></plist>'
    ;;
  *" -dvvv "*)
    echo 'Identifier=dev.lpm.cli' >&2
    echo 'TeamIdentifier=823S8YKMRW' >&2
    if staged_override staged-cdhash; then
      echo "CDHash=$(cat "$LPM_TEST_TOOL_STATE/staged-cdhash")" >&2
    else
      echo 'CDHash=0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c' >&2
    fi
    ;;
esac
exit 0
EOF
    # Decodes a provisioning profile the way `openssl smime -out` does. Like
    # macOS's LibreSSL, it writes nothing yet exits 0 when OPENSSL_CONF names
    # a configuration, and it writes nothing when profile-not-written exists.
    cat > "$CLEAN_PATH_DIR/openssl" <<'EOF'
#!/bin/sh
[ "$1 $2 $3 $4 $5 $6" = "smime -verify -noverify -nosigs -inform DER" ] || exit 99
if [ -n "${OPENSSL_CONF:-}" ]; then
  echo "failed to load configuration" >&2
  exit 0
fi
if [ -n "${LPM_TEST_TOOL_STATE:-}" ] && [ -e "$LPM_TEST_TOOL_STATE/profile-not-written" ]; then
  exit 0
fi
while [ "$#" -gt 0 ]; do
  [ "$1" = -out ] && out="$2"
  shift
done
cat > "$out" <<'PLIST'
<?xml version="1.0"?><plist><dict><key>TeamIdentifier</key><array><string>823S8YKMRW</string></array><key>Entitlements</key><dict><key>com.apple.application-identifier</key><string>823S8YKMRW.dev.lpm.cli</string><key>keychain-access-groups</key><array><string>823S8YKMRW.*</string></array></dict></dict></plist>
PLIST
EOF
    chmod +x "$CLEAN_PATH_DIR/codesign" "$CLEAN_PATH_DIR/openssl"
  fi
}

# Run install.sh against the running server with a clean install dir.
# Sets RUN_OUT (combined stdout+stderr) and RUN_RC (exit code).
run_install_sh() {
  install_root="${RUN_INSTALL_ROOT_OVERRIDE:-}"
  if [ -z "$install_root" ]; then
    install_root="$(mktemp -d)"
  fi
  test_codesign=""
  test_openssl=""
  if [ "$(PATH="$CLEAN_PATH_DIR" uname -s)" = "Darwin" ]; then
    test_codesign="$CLEAN_PATH_DIR/codesign"
    test_openssl="$CLEAN_PATH_DIR/openssl"
  fi
  set +e
  RUN_OUT="$(
    PATH="$CLEAN_PATH_DIR" \
    LPM_INSTALL_TEST_API_URL="http://127.0.0.1:$SERVER_PORT/api.json" \
    LPM_INSTALL_TEST_DOWNLOAD_BASE="http://127.0.0.1:$SERVER_PORT" \
    LPM_INSTALL_TEST_CODESIGN="$test_codesign" \
    LPM_INSTALL_TEST_OPENSSL="$test_openssl" \
    LPM_INSTALL_TEST_SYSCTL="${LPM_INSTALL_TEST_SYSCTL:-}" \
    LPM_INSTALL_TEST_MACOS_VERSION="${LPM_INSTALL_TEST_MACOS_VERSION:-}" \
    LPM_INSTALL_TEST_DESKTOP_MENUBAR="${LPM_INSTALL_TEST_DESKTOP_MENUBAR:-}" \
    LPM_INSTALL_TEST_INTERRUPT_AFTER="${LPM_INSTALL_TEST_INTERRUPT_AFTER:-}" \
    LPM_NO_MENUBAR="${LPM_NO_MENUBAR:-}" \
    CI="${CI:-}" \
    GITHUB_ACTIONS="${GITHUB_ACTIONS:-}" \
    SSH_CONNECTION="${SSH_CONNECTION:-}" \
    SSH_CLIENT="${SSH_CLIENT:-}" \
    SSH_TTY="${SSH_TTY:-}" \
    LPM_MV_FAILURE_COUNT_FILE="${LPM_MV_FAILURE_COUNT_FILE:-}" \
    LPM_TEST_TOOL_STATE="${LPM_TEST_TOOL_STATE:-}" \
    LPM_TEST_COSIGN_REFUSES="${LPM_TEST_COSIGN_REFUSES:-}" \
    LPM_TEST_COSIGN_REFUSED_TRIGGER="${LPM_TEST_COSIGN_REFUSED_TRIGGER:-}" \
    RELEASE_COMMIT="${RELEASE_COMMIT:-}" \
    HOME="$install_root" \
    CURL_HOME="$install_root" \
    LPM_INSTALL_INSECURE="${LPM_INSTALL_INSECURE:-}" \
    LPM_INSTALL_MIN_VERSION_OVERRIDE="${LPM_INSTALL_MIN_VERSION_OVERRIDE:-}" \
    LPM_INSTALL_REQUIRE_SIGSTORE="${LPM_INSTALL_REQUIRE_SIGSTORE:-}" \
    LPM_INSTALL_VERSION="${LPM_INSTALL_VERSION:-}" \
    LPM_INSTALL_CHANNEL="${LPM_INSTALL_CHANNEL:-}" \
    sh "$INSTALL_SH" 2>&1
  )"
  RUN_RC=$?
  set -e
  RUN_INSTALL_DIR="$install_root/.lpm/bin"
}

run_shell_setup_tests() {
  build_clean_path
  make_happy_fixture
  trap 'stop_server' EXIT
  start_server "$FIXTURE_DIR"
  shell_fixture="$(mktemp -d)"
  case "$1" in
    missing-fish-directory)
      SHELL=/usr/bin/fish RUN_INSTALL_ROOT_OVERRIDE="$shell_fixture/home" run_install_sh
      [ "$RUN_RC" -eq 0 ] || fail "Fish setup must create its directory: $RUN_OUT"
      [ -f "$shell_fixture/home/.config/fish/config.fish" ] || fail "Fish config missing"
      ;;
    quoted-fish-path)
      shell_home="$shell_fixture/fish home"
      mkdir -p "$shell_home/.config/fish"
      SHELL=/usr/bin/fish RUN_INSTALL_ROOT_OVERRIDE="$shell_home" run_install_sh
      [ "$RUN_RC" -eq 0 ] || fail "Fish installation failed: $RUN_OUT"
      grep -Fqx "fish_add_path -- '$shell_home/.lpm/bin'" "$shell_home/.config/fish/config.fish" \
        || fail "Fish path must be one quoted argument"
      ;;
    literal-shell-paths)
      for shell_name in bash zsh fish; do
        shell_bin="$(command -v "$shell_name" || true)"
        if [ -z "$shell_bin" ]; then
          echo "SKIP: $shell_name is unavailable for native PATH evaluation"
          continue
        fi
        shell_home="$shell_fixture/home space ' quote \\\\ slash \$dollar \$(false)"
        mkdir -p "$shell_home/.config/fish"
        SHELL="$shell_bin" RUN_INSTALL_ROOT_OVERRIDE="$shell_home" run_install_sh
        [ "$RUN_RC" -eq 0 ] || fail "Special-character installation failed: $RUN_OUT"
        case "$shell_name" in
          fish)
            shell_rc="$shell_home/.config/fish/config.fish"
            # Fish's system configuration connects fish_user_paths to PATH.
            HOME="$shell_home" LPM_TEST_RC="$shell_rc" LPM_TEST_BIN="$shell_home/.lpm/bin" \
              "$shell_bin" -c 'source "$LPM_TEST_RC"; contains -- "$LPM_TEST_BIN" $PATH' \
              || {
                cat "$shell_rc"
                HOME="$shell_home" LPM_TEST_RC="$shell_rc" LPM_TEST_BIN="$shell_home/.lpm/bin" \
                  "$shell_bin" -c 'source "$LPM_TEST_RC"; string escape -- "$LPM_TEST_BIN" $PATH'
                fail "Fish did not preserve the literal installation path"
              }
            ;;
          *)
            if [ "$shell_name" = "bash" ] && [ "$(uname -s)" = "Darwin" ]; then
              shell_rc="$shell_home/.bash_profile"
            else
              shell_rc="$shell_home/.${shell_name}rc"
            fi
            HOME="$shell_home" LPM_TEST_RC="$shell_rc" LPM_TEST_BIN="$shell_home/.lpm/bin" \
              "$shell_bin" -c '. "$LPM_TEST_RC"; case ":$PATH:" in *":$LPM_TEST_BIN:"*) exit 0;; *) exit 1;; esac' \
              || fail "$shell_name did not preserve the literal installation path"
            ;;
        esac
      done
      ;;
    repeated-path-setup)
      for shell_name in bash zsh fish; do
        shell_home="$shell_fixture/$shell_name"
        mkdir -p "$shell_home/.config/fish"
        for iteration in 1 2 3; do
          SHELL="/usr/bin/$shell_name" RUN_INSTALL_ROOT_OVERRIDE="$shell_home" run_install_sh
          [ "$RUN_RC" -eq 0 ] || fail "Repeated installation failed: $RUN_OUT"
        done
        case "$shell_name" in
          fish) shell_rc="$shell_home/.config/fish/config.fish" ;;
          bash)
            if [ "$(uname -s)" = "Darwin" ]; then
              shell_rc="$shell_home/.bash_profile"
            else
              shell_rc="$shell_home/.bashrc"
            fi
            ;;
          *) shell_rc="$shell_home/.${shell_name}rc" ;;
        esac
        [ "$(grep -Fc "$shell_home/.lpm/bin" "$shell_rc")" -eq 1 ] \
          || fail "Repeated installs duplicate $shell_name PATH setup"
      done
      ;;
  esac
  stop_server
  trap - EXIT
  rm -rf "$FIXTURE_DIR" "$CLEAN_PATH_DIR" "$shell_fixture"
  pass "$1"
}

if [ "${1:-}" = "--shell-setup" ]; then
  run_shell_setup_tests "$2"
  exit 0
fi

build_clean_path

# ── Case 1: syntax check ─────────────────────────────────────────
sh -n "$INSTALL_SH" || fail "install.sh has shell syntax errors"
pass "install.sh shell syntax"

# ── Case 1b: the installer depends only on the release and macOS ─
# Each xcrun shim in /usr/bin is a hard link of git (the Command Line Tools
# shims) or xcodebuild (the Xcode-only shims, stapler among them), and fails
# on a Mac without developer tools. Gatekeeper's assessors and Apple's
# services answer from the Mac's security policy and the network, so a
# genuine release could be refused on some Macs.
if grep -v '^[[:space:]]*#' "$INSTALL_SH" | grep -Eq '(^|[^[:alnum:]_])(xcrun|stapler|xcode-select|spctl|syspolicy_check)([^[:alnum:]_]|$)|apple(-cloudkit)?\.com'; then
  fail "install.sh depends on a developer tool, a Gatekeeper assessor or an Apple service: $(grep -n -E '(xcrun|stapler|xcode-select|spctl|syspolicy_check)|apple(-cloudkit)?\.com' "$INSTALL_SH" | grep -v ':[[:space:]]*#')"
fi
if [ "$HOST_OS" = "Darwin" ]; then
  shim_identities="$(stat -f '%d:%i' /usr/bin/git /usr/bin/xcodebuild)"
  harness_clean_path_dir="${CLEAN_PATH_DIR:-}"
  build_clean_path
  absolute_tools="$(sed -n 's/^MACOS_[A-Z0-9_]*_TOOL="\(\/[^"]*\)"$/\1/p' "$INSTALL_SH")"
  [ -n "$absolute_tools" ] || fail "found no macOS tool paths in install.sh"
  for tool in $absolute_tools $(find "$CLEAN_PATH_DIR" -type l); do
    resolved="$tool"
    [ -L "$tool" ] && resolved="$(readlink "$tool")"
    [ -x "$resolved" ] || fail "$resolved does not ship with this macOS"
    if printf '%s\n' "$shim_identities" | grep -Fxq "$(stat -L -f '%d:%i' "$resolved")"; then
      fail "install.sh runs $resolved, an xcrun shim that needs Xcode or the Command Line Tools"
    fi
  done
  rm -rf "$CLEAN_PATH_DIR"
  CLEAN_PATH_DIR="$harness_clean_path_dir"
fi
pass "install.sh needs no developer tool, Gatekeeper assessor or Apple service"

# ── Case 2: sudo transition fails before installer activity ───
sudo_path_dir="$(mktemp -d)"
sudo_home_dir="$(mktemp -d)"
ln -s "$(command -v sh)" "$sudo_path_dir/sh"
printf '#!/bin/sh\n[ "$1" = "-u" ] || exit 2\necho 0\n' > "$sudo_path_dir/id"
chmod +x "$sudo_path_dir/id"
actual_exit=0
out="$(PATH="$sudo_path_dir" HOME="$sudo_home_dir" SUDO_USER="alice" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
[ "$actual_exit" -ne 0 ] || fail "sudo install should fail before installation"
echo "$out" | grep -q "does not support installation through sudo" \
  || fail "sudo failure did not explain the policy: $out"
[ ! -e "$sudo_home_dir/.lpm" ] \
  || fail "sudo failure created files before rejecting the install"
rm -rf "$sudo_path_dir" "$sudo_home_dir"
pass "sudo transition fails before installer activity"

# ── Case 3: Linux x64 musl selects the musl artifact ──────────
rm -f "$CLEAN_PATH_DIR/uname"
printf '#!/bin/sh\ncase "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n' > "$CLEAN_PATH_DIR/uname"
chmod +x "$CLEAN_PATH_DIR/uname"
printf '#!/bin/sh\necho "musl libc (x86_64)" >&2\nexit 1\n' > "$CLEAN_PATH_DIR/ldd"
chmod +x "$CLEAN_PATH_DIR/ldd"
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
fixture_executable 'musl-binary-bytes' "$FIXTURE_VERSION" > "$fdir/lpm-linux-x64-musl"
sha="$($SHA_TOOL "$fdir/lpm-linux-x64-musl" | awk '{print $1}')"
printf '%s  %s\n' "$sha" "lpm-linux-x64-musl" > "$fdir/SHA256SUMS.txt"
printf 'dummy-sigstore-bundle' > "$fdir/SHA256SUMS.txt.sigstore"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] || fail "musl platform install failed with exit $RUN_RC; out: $RUN_OUT"
echo "$RUN_OUT" | grep -q "manifest .*enumerate" \
  && fail "musl platform selected the wrong manifest entry: $RUN_OUT"
[ -x "$RUN_INSTALL_DIR/lpm" ] || fail "musl platform did not install an executable"
rm -rf "$fdir" "$CLEAN_PATH_DIR"
build_clean_path
pass "Linux x64 musl selects the musl artifact"

# ── Case 3a: Linux installs the compressed binary a release lists ─
# Serves a Linux x64 musl release from $fdir, whose manifest lists the binary
# and its compressed copy, to an installer that can run gzip when $1 is 1.
compressed_binary="lpm-linux-x64-musl"
make_compressed_release() {
  build_clean_path
  rm -f "$CLEAN_PATH_DIR/uname"
  printf '#!/bin/sh\ncase "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n' > "$CLEAN_PATH_DIR/uname"
  printf '#!/bin/sh\necho "musl libc (x86_64)" >&2\nexit 1\n' > "$CLEAN_PATH_DIR/ldd"
  chmod +x "$CLEAN_PATH_DIR/uname" "$CLEAN_PATH_DIR/ldd"
  if [ "$1" = "1" ]; then
    ln -s "$(command -v gzip)" "$CLEAN_PATH_DIR/gzip"
  fi
  fdir="$(mktemp -d)"
  printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
  fixture_executable 'compressed-binary-bytes' "$FIXTURE_VERSION" > "$fdir/$compressed_binary"
  gzip -9 -n -c "$fdir/$compressed_binary" > "$fdir/$compressed_binary.gz"
  (cd "$fdir" && $SHA_TOOL "$compressed_binary" "$compressed_binary.gz" > SHA256SUMS.txt)
  printf 'dummy-sigstore-bundle' > "$fdir/SHA256SUMS.txt.sigstore"
}
run_compressed_release() {
  trap 'stop_server' EXIT
  start_server "$fdir"
  run_install_sh
  stop_server
  trap - EXIT
  set -- "$RUN_INSTALL_DIR"/.lpm.new.*
  [ ! -e "$1" ] || fail "the installer left $1 behind: $RUN_OUT"
}

make_compressed_release 1
expected_binary="$(mktemp)"
mv "$fdir/$compressed_binary" "$expected_binary"
run_compressed_release
[ "$RUN_RC" -eq 0 ] || fail "compressed install failed with exit $RUN_RC; out: $RUN_OUT"
cmp -s "$expected_binary" "$RUN_INSTALL_DIR/lpm" || fail "compressed install did not install the unpacked binary"
[ -x "$RUN_INSTALL_DIR/lpm" ] || fail "compressed install did not install an executable"
[ "$(readlink "$RUN_INSTALL_DIR/lpx")" = "lpm" ] || fail "compressed install did not link lpx"
compressed_mode="$(ls -l "$RUN_INSTALL_DIR/lpm" | cut -c1-10)"
rm -rf "$fdir" "$expected_binary" "$CLEAN_PATH_DIR"
pass "Linux installs the compressed binary a release lists"

make_compressed_release 1
printf 'tampered' >> "$fdir/$compressed_binary.gz"
run_compressed_release
[ "$RUN_RC" -ne 0 ] || fail "a compressed binary other than the listed one was installed: $RUN_OUT"
echo "$RUN_OUT" | grep -Fq "SHA-256 mismatch for $compressed_binary.gz" \
  || fail "a tampered compressed binary was not refused by its checksum: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a tampered compressed binary was left installed"
rm -rf "$fdir" "$CLEAN_PATH_DIR"
pass "Linux refuses a compressed binary that isn't the listed one"

make_compressed_release 1
fixture_executable 'another-binary' "$FIXTURE_VERSION" > "$fdir/$compressed_binary"
(cd "$fdir" && $SHA_TOOL "$compressed_binary" "$compressed_binary.gz" > SHA256SUMS.txt)
run_compressed_release
[ "$RUN_RC" -ne 0 ] || fail "a compressed binary that unpacks to another one was installed: $RUN_OUT"
echo "$RUN_OUT" | grep -Eq "SHA-256 mismatch for $compressed_binary\$" \
  || fail "the unpacked binary was not checked against its own checksum: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a compressed binary that unpacks to another one was left installed"
rm -rf "$fdir" "$CLEAN_PATH_DIR"
pass "Linux checks the unpacked binary against its own checksum"

make_compressed_release 1
python3 -c 'import sys; [sys.stdout.buffer.write(bytes(1024 * 1024)) for _ in range(513)]' \
  | gzip -1 -n -c > "$fdir/$compressed_binary.gz"
(cd "$fdir" && $SHA_TOOL "$compressed_binary" "$compressed_binary.gz" > SHA256SUMS.txt)
run_compressed_release
[ "$RUN_RC" -ne 0 ] || fail "a compressed binary over the size limit was installed: $RUN_OUT"
echo "$RUN_OUT" | grep -Fq "couldn't unpack $compressed_binary.gz" \
  || fail "unpacking did not stop at the size limit: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a compressed binary over the size limit was left installed"
rm -rf "$fdir" "$CLEAN_PATH_DIR"
pass "Linux stops unpacking a binary at the size limit"

make_compressed_release 0
rm -f "$fdir/$compressed_binary.gz"
run_compressed_release
[ "$RUN_RC" -eq 0 ] || fail "an installer without gzip did not fall back to the raw binary: $RUN_OUT"
cmp -s "$fdir/$compressed_binary" "$RUN_INSTALL_DIR/lpm" || fail "an installer without gzip installed the wrong binary"
[ "$(ls -l "$RUN_INSTALL_DIR/lpm" | cut -c1-10)" = "$compressed_mode" ] \
  || fail "a compressed install has other permissions ($compressed_mode) than a raw one"
rm -rf "$fdir" "$CLEAN_PATH_DIR"
build_clean_path
pass "Linux without gzip installs the raw binary"

# ── Case 3: Linux ARM64 musl fails instead of selecting GNU ────
rm -f "$CLEAN_PATH_DIR/uname"
printf '#!/bin/sh\ncase "$1" in -s) echo Linux ;; -m) echo aarch64 ;; esac\n' > "$CLEAN_PATH_DIR/uname"
chmod +x "$CLEAN_PATH_DIR/uname"
printf '#!/bin/sh\necho "musl libc (aarch64)" >&2\nexit 1\n' > "$CLEAN_PATH_DIR/ldd"
chmod +x "$CLEAN_PATH_DIR/ldd"
actual_exit=0
out="$(PATH="$CLEAN_PATH_DIR" HOME="$(mktemp -d)" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
[ "$actual_exit" -ne 0 ] || fail "Linux ARM64 musl should fail without an official artifact"
echo "$out" | grep -q "Linux musl ARM64" \
  || fail "Linux ARM64 musl failure did not explain the unsupported target: $out"
rm -rf "$CLEAN_PATH_DIR"
build_clean_path
pass "Linux ARM64 musl does not select the GNU artifact"

# ── Case 3b: fail-closed with actionable message when curl is missing ──
no_curl_bin="$(mktemp -d)"
for tool in sh id uname mktemp rm basename grep awk sed cat tr sha256sum shasum; do
  src="$(command -v "$tool" 2>/dev/null || true)"
  if [ -n "$src" ]; then
    ln -s "$src" "$no_curl_bin/$tool"
  fi
done
actual_exit=0
out="$(PATH="$no_curl_bin" LPM_INSTALL_VERSION="v0.91.0" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
[ "$actual_exit" -ne 0 ] || fail "install.sh exited 0 when curl missing; expected non-zero"
echo "$out" | grep -q "'curl' is required" \
  || fail "install.sh did not name missing curl: $out"
if echo "$out" | grep -q "does not ship a signed checksums manifest"; then
  fail "install.sh falsely blamed missing checksums manifest when curl was absent: $out"
fi
rm -rf "$no_curl_bin"
pass "fail-closed with curl preflight when curl is missing"

# ── Case 4: fail-closed when sha256sum/shasum missing ──────────
empty_bin="$(mktemp -d)"
for tool in sh id uname mktemp rm basename grep awk curl sed cat tr; do
  src="$(command -v "$tool" 2>/dev/null || true)"
  if [ -n "$src" ]; then
    ln -s "$src" "$empty_bin/$tool"
  fi
done
actual_exit=0
out="$(PATH="$empty_bin" LPM_INSTALL_INSECURE="" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
[ "$actual_exit" -ne 0 ] || fail "install.sh exited 0 when SHA tools missing; expected non-zero"
echo "$out" | grep -q "neither 'sha256sum' nor 'shasum'" \
  || fail "install.sh did not name the missing tool: $out"
echo "$out" | grep -q "LPM_INSTALL_INSECURE=1" \
  || fail "install.sh did not surface the LPM_INSTALL_INSECURE=1 escape valve: $out"
rm -rf "$empty_bin"
pass "fail-closed when SHA tools missing"

# ── Case 4: loopback enforcement on test override env vars ────
actual_exit=0
out="$(LPM_INSTALL_TEST_API_URL="http://attacker.example/x" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
[ "$actual_exit" -ne 0 ] || fail "non-loopback API URL should fail-closed; got exit 0"
echo "$out" | grep -q "127.0.0.1" || fail "expected loopback-only error: $out"
actual_exit=0
out="$(LPM_INSTALL_TEST_DOWNLOAD_BASE="http://attacker.example/x" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
[ "$actual_exit" -ne 0 ] || fail "non-loopback DOWNLOAD_BASE should fail-closed; got exit 0"
echo "$out" | grep -q "127.0.0.1" || fail "expected loopback-only error: $out"
for spoofed_url in \
  "http://localhost.attacker.example/x" \
  "http://127.0.0.1.attacker.example/x" \
  "http://localhost:80.attacker.example/x" \
  "http://127.0.0.1:1@attacker.example:80/x" \
  "http://localhost:x@attacker.example:80/x" \
  "http://[::1]:1@attacker.example:80/x" \
  "http://127.0.0.1@attacker.example/x"
do
  for override in LPM_INSTALL_TEST_API_URL LPM_INSTALL_TEST_DOWNLOAD_BASE; do
    actual_exit=0
    out="$(env "$override=$spoofed_url" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
    [ "$actual_exit" -ne 0 ] || fail "$override must fail closed for $spoofed_url"
    echo "$out" | grep -q "must point at 127.0.0.1" || fail "$override accepted $spoofed_url: $out"
  done
done
for override in LPM_INSTALL_TEST_CODESIGN LPM_INSTALL_TEST_OPENSSL LPM_INSTALL_TEST_MACOS_VERSION; do
  actual_exit=0
  out="$(env "$override=/tmp/fake-tool" sh "$INSTALL_SH" 2>&1)" || actual_exit=$?
  [ "$actual_exit" -ne 0 ] || fail "$override should require loopback endpoints"
  echo "$out" | grep -q "loopback test endpoints" \
    || fail "$override failure did not explain the loopback requirement: $out"
done
pass "test-override env vars are loopback-gated"

# ── Case 4b: macOS minimum version gate ────────────────────────
if [ "$(uname -s)" = "Darwin" ]; then
  make_happy_fixture
  trap 'stop_server' EXIT
  start_server "$FIXTURE_DIR"
  LPM_INSTALL_TEST_MACOS_VERSION="14.7.1" run_install_sh
  unset LPM_INSTALL_TEST_MACOS_VERSION
  [ "$RUN_RC" -ne 0 ] || fail "install.sh must refuse macOS 14.7.1 for a 15.0 bundle"
  echo "$RUN_OUT" | grep -q "requires macOS 15.0 or newer (detected macOS 14.7.1)" \
    || fail "macOS 14.7.1 refusal did not explain macOS 15.0 requirement: $RUN_OUT"
  [ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "macOS version refusal left an executable behind"

  LPM_INSTALL_TEST_MACOS_VERSION="10.15.7" run_install_sh
  unset LPM_INSTALL_TEST_MACOS_VERSION
  [ "$RUN_RC" -ne 0 ] || fail "install.sh must refuse macOS 10.15.7 for a 15.0 bundle"
  echo "$RUN_OUT" | grep -q "requires macOS 15.0 or newer (detected macOS 10.15.7)" \
    || fail "macOS 10.15.7 refusal did not explain macOS 15.0 requirement: $RUN_OUT"

  LPM_INSTALL_TEST_MACOS_VERSION="not-a-version" run_install_sh
  unset LPM_INSTALL_TEST_MACOS_VERSION
  [ "$RUN_RC" -ne 0 ] || fail "install.sh must fail closed on unparseable macOS version"
  echo "$RUN_OUT" | grep -q "could not determine macOS version" \
    || fail "unparseable macOS version refusal lacked diagnostic: $RUN_OUT"

  LPM_INSTALL_TEST_MACOS_VERSION="15.0" run_install_sh
  unset LPM_INSTALL_TEST_MACOS_VERSION
  stop_server
  trap - EXIT
  [ "$RUN_RC" -eq 0 ] || fail "install.sh must accept exact boundary macOS 15.0: $RUN_OUT"
  [ -x "$RUN_INSTALL_DIR/lpm" ] || fail "boundary macOS 15.0 install did not produce executable"

  # Older bundles declaring LSMinimumSystemVersion 11.0 still install on macOS 14.
  make_happy_fixture
  write_release_asset "$FIXTURE_DIR" "fake-lpm-binary-payload-v11" 1 "$FIXTURE_VERSION" "11.0"
  older_sha="$($SHA_TOOL "$FIXTURE_DIR/$RELEASE_ASSET" | awk '{print $1}')"
  printf '%s  %s\n' "$older_sha" "$RELEASE_ASSET" > "$FIXTURE_DIR/SHA256SUMS.txt"
  trap 'stop_server' EXIT
  start_server "$FIXTURE_DIR"
  LPM_INSTALL_TEST_MACOS_VERSION="14.7.1" run_install_sh
  unset LPM_INSTALL_TEST_MACOS_VERSION
  stop_server
  trap - EXIT
  [ "$RUN_RC" -eq 0 ] || fail "install.sh must allow macOS 11.0 bundles on macOS 14.7.1: $RUN_OUT"
  pass "macOS minimum version gate enforces Info.plist LSMinimumSystemVersion"
fi

# ── Case 5: happy path ─────────────────────────────────────────
make_happy_fixture
trap 'stop_server' EXIT
start_server "$FIXTURE_DIR"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] || fail "happy-path exit code was $RUN_RC; out: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Verified SHA-256:" \
  || fail "happy-path did not log SHA verification: $RUN_OUT"
[ -x "$RUN_INSTALL_DIR/lpm" ] \
  || fail "happy-path did not produce executable at $RUN_INSTALL_DIR/lpm"
# Bytes installed must match the fixture binary's bytes exactly —
# guards against a future regression that "verifies" but installs
# different bytes.
installed_sha="$($SHA_TOOL "$RUN_INSTALL_DIR/lpm" | awk '{print $1}')"
fixture_sha="$($SHA_TOOL "$LAST_FIXTURE_EXECUTABLE" | awk '{print $1}')"
[ "$installed_sha" = "$fixture_sha" ] \
  || fail "happy-path installed bytes differ from fixture (installed=$installed_sha fixture=$fixture_sha)"
if [ "$HOST_OS" = "Darwin" ]; then
  [ -d "$(dirname "$RUN_INSTALL_DIR")/libexec/LPM CLI.app" ] \
    || fail "macOS install did not preserve LPM CLI.app"
  [ -L "$RUN_INSTALL_DIR/lpm" ] || fail "macOS lpm command is not a direct symlink"
  [ -L "$RUN_INSTALL_DIR/lpx" ] || fail "macOS lpx command is not a direct symlink"
  [ "$(readlink "$RUN_INSTALL_DIR/lpm")" = "../libexec/LPM CLI.app/Contents/MacOS/lpm-rs" ] \
    || fail "macOS lpm symlink target is incorrect"
  [ "$(readlink "$RUN_INSTALL_DIR/lpx")" = "../libexec/LPM CLI.app/Contents/MacOS/lpm-rs" ] \
    || fail "macOS lpx symlink target is incorrect"

  rollback_home="${RUN_INSTALL_DIR%/.lpm/bin}"
  rollback_app="$(dirname "$RUN_INSTALL_DIR")/libexec/LPM CLI.app"
  rollback_executable="$rollback_app/Contents/MacOS/lpm-rs"
  rollback_sha="$($SHA_TOOL "$rollback_executable" | awk '{print $1}')"
  mv_count_file="$(mktemp)"
  rm -f "$CLEAN_PATH_DIR/mv"
  cat > "$CLEAN_PATH_DIR/mv" <<'EOF'
#!/bin/sh
count=0
if [ -s "$LPM_MV_FAILURE_COUNT_FILE" ]; then count=$(cat "$LPM_MV_FAILURE_COUNT_FILE"); fi
count=$((count + 1))
printf '%s\n' "$count" > "$LPM_MV_FAILURE_COUNT_FILE"
if [ "$count" -eq 2 ]; then exit 91; fi
exec /bin/mv "$@"
EOF
  chmod +x "$CLEAN_PATH_DIR/mv"
  trap 'stop_server' EXIT
  start_server "$FIXTURE_DIR"
  RUN_INSTALL_ROOT_OVERRIDE="$rollback_home" LPM_MV_FAILURE_COUNT_FILE="$mv_count_file" run_install_sh
  unset RUN_INSTALL_ROOT_OVERRIDE LPM_MV_FAILURE_COUNT_FILE
  stop_server
  trap - EXIT
  rm -f "$CLEAN_PATH_DIR/mv"
  ln -s "$(command -v mv)" "$CLEAN_PATH_DIR/mv"
  [ "$RUN_RC" -ne 0 ] || fail "macOS partial backup failure should fail the install"
  echo "$RUN_OUT" | grep -q "restoring the previous installation" \
    || fail "macOS partial backup failure did not start rollback: $RUN_OUT"
  [ -d "$rollback_app" ] || fail "macOS rollback did not restore the existing app"
  [ "$($SHA_TOOL "$rollback_executable" | awk '{print $1}')" = "$rollback_sha" ] \
    || fail "macOS rollback changed the existing app executable"
  [ -L "$RUN_INSTALL_DIR/lpm" ] || fail "macOS rollback did not preserve the lpm command"
  [ -L "$RUN_INSTALL_DIR/lpx" ] || fail "macOS rollback did not preserve the lpx command"

  write_release_asset "$FIXTURE_DIR" 'replacement-binary-bytes'
  replacement_sha="$($SHA_TOOL "$FIXTURE_DIR/$RELEASE_ASSET" | awk '{print $1}')"
  printf '%s  %s\n' "$replacement_sha" "$RELEASE_ASSET" > "$FIXTURE_DIR/SHA256SUMS.txt"
  for interruption_boundary in \
    moved-app moved-lpm moved-lpx installed-app installed-lpm installed-lpx
  do
    trap 'stop_server' EXIT
    start_server "$FIXTURE_DIR"
    RUN_INSTALL_ROOT_OVERRIDE="$rollback_home" \
      LPM_INSTALL_TEST_INTERRUPT_AFTER="$interruption_boundary" \
      run_install_sh
    unset RUN_INSTALL_ROOT_OVERRIDE LPM_INSTALL_TEST_INTERRUPT_AFTER
    stop_server
    trap - EXIT

    [ "$RUN_RC" -ne 0 ] \
      || fail "macOS interruption at $interruption_boundary should fail the install"
    echo "$RUN_OUT" | grep -q "restoring the previous installation" \
      || fail "macOS interruption at $interruption_boundary did not start rollback: $RUN_OUT"
    [ -d "$rollback_app" ] \
      || fail "macOS interruption at $interruption_boundary removed the existing app"
    [ "$($SHA_TOOL "$rollback_executable" | awk '{print $1}')" = "$rollback_sha" ] \
      || fail "macOS interruption at $interruption_boundary changed the existing app"
    [ -L "$RUN_INSTALL_DIR/lpm" ] \
      || fail "macOS interruption at $interruption_boundary removed lpm"
    [ -L "$RUN_INSTALL_DIR/lpx" ] \
      || fail "macOS interruption at $interruption_boundary removed lpx"
  done

  rollback_failure_count_file="$(mktemp)"
  rm -f "$CLEAN_PATH_DIR/mv"
  cat > "$CLEAN_PATH_DIR/mv" <<'EOF'
#!/bin/sh
count=0
if [ -s "$LPM_MV_FAILURE_COUNT_FILE" ]; then count=$(cat "$LPM_MV_FAILURE_COUNT_FILE"); fi
count=$((count + 1))
printf '%s\n' "$count" > "$LPM_MV_FAILURE_COUNT_FILE"
# Fail installation of the new lpx link, then fail restoration of the old lpm
# link after the previous app has already been restored.
case "$count" in
  6|9) exit 91 ;;
esac
exec /bin/mv "$@"
EOF
  chmod +x "$CLEAN_PATH_DIR/mv"
  trap 'stop_server' EXIT
  start_server "$FIXTURE_DIR"
  RUN_INSTALL_ROOT_OVERRIDE="$rollback_home" \
    LPM_MV_FAILURE_COUNT_FILE="$rollback_failure_count_file" \
    run_install_sh
  unset RUN_INSTALL_ROOT_OVERRIDE LPM_MV_FAILURE_COUNT_FILE
  stop_server
  trap - EXIT
  rm -f "$CLEAN_PATH_DIR/mv"
  ln -s "$(command -v mv)" "$CLEAN_PATH_DIR/mv"

  [ "$RUN_RC" -ne 0 ] || fail "macOS rollback-operation failure should fail the install"
  echo "$RUN_OUT" | grep -q "rollback was incomplete" \
    || fail "macOS rollback-operation failure was not reported: $RUN_OUT"
  rollback_stage=$(printf '%s\n' "$RUN_OUT" | sed -n 's/^Rollback data was retained at //p')
  [ -n "$rollback_stage" ] \
    || fail "macOS rollback-operation failure did not report retained data: $RUN_OUT"
  [ "$(cat "$rollback_failure_count_file")" -eq 10 ] \
    || fail "macOS rollback was attempted more than once after an inverse failed"
  [ -d "$rollback_app" ] \
    || fail "macOS rollback re-entry moved the already-restored app away"
  [ "$($SHA_TOOL "$rollback_executable" | awk '{print $1}')" = "$rollback_sha" ] \
    || fail "macOS rollback-operation failure changed the restored app"
  [ -L "$rollback_stage/previous-lpm" ] \
    || fail "macOS rollback did not retain the unrestored lpm command"
  [ -L "$RUN_INSTALL_DIR/lpx" ] \
    || fail "macOS rollback-operation failure removed the restored lpx command"
  rm -rf "$rollback_stage"
  rm -f "$rollback_failure_count_file"
fi
rm -rf "$FIXTURE_DIR"
pass "happy path installs the verified binary"

# ── Case 6: nightly channel installs the verified nightly ──────
fdir="$(mktemp -d)"
printf '{"version": "%s"}\n' "${NIGHTLY_VERSION#v}" > "$fdir/api.json"
write_release_asset "$fdir" 'nightly-binary-bytes' 1 "$NIGHTLY_VERSION"
sha="$($SHA_TOOL "$fdir/$RELEASE_ASSET" | awk '{print $1}')"
printf '%s  %s\n' "$sha" "$RELEASE_ASSET" > "$fdir/SHA256SUMS.txt"
printf 'dummy-sigstore-bundle' > "$fdir/SHA256SUMS.txt.sigstore"
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_CHANNEL=nightly run_install_sh
unset LPM_INSTALL_CHANNEL
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] || fail "nightly install failed with exit $RUN_RC; out: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Detecting latest nightly version" \
  || fail "nightly install did not report nightly lookup: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Installing LPM CLI $NIGHTLY_VERSION (nightly channel)" \
  || fail "nightly install did not report resolved channel/version: $RUN_OUT"
[ -x "$RUN_INSTALL_DIR/lpm" ] || fail "nightly install did not produce an executable"
rm -rf "$fdir"
pass "nightly channel installs the verified nightly"

# ── Case 7: automatic channel lookups reject crossed versions ───
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$NIGHTLY_VERSION" > "$fdir/api.json"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "stable channel must reject a nightly API response"
echo "$RUN_OUT" | grep -q "stable channel returned prerelease" \
  || fail "stable channel rejection was unclear: $RUN_OUT"

printf '{"version": "0.71.0"}\n' > "$fdir/api.json"
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_CHANNEL=nightly run_install_sh
unset LPM_INSTALL_CHANNEL
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "nightly channel must reject a stable registry response"
echo "$RUN_OUT" | grep -q "nightly channel returned non-nightly" \
  || fail "nightly channel rejection was unclear: $RUN_OUT"
rm -rf "$fdir"
pass "automatic channel lookups reject crossed versions"

# ── Case 8: invalid release channel fails closed ────────────────
actual_exit=0
out="$(PATH="$CLEAN_PATH_DIR" HOME="$(mktemp -d)" LPM_INSTALL_CHANNEL=canary sh "$INSTALL_SH" 2>&1)" \
  || actual_exit=$?
[ "$actual_exit" -ne 0 ] || fail "invalid install channel should fail"
echo "$out" | grep -q "must be 'stable' or 'nightly'" \
  || fail "invalid install channel error was unclear: $out"
pass "invalid install channel fails closed"

# ── Case 9: explicit version skips the latest-release API ──────
fdir="$(mktemp -d)"
write_signed_release "$fdir" 'explicit-version-binary-bytes' "$FIXTURE_VERSION"
# Deliberately omit api.json. If install.sh still fetches the latest
# release API while LPM_INSTALL_VERSION is set, this case fails closed.
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_VERSION="$FIXTURE_VERSION" run_install_sh
unset LPM_INSTALL_VERSION
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] || fail "explicit-version path failed with exit $RUN_RC; out: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Using requested version $FIXTURE_VERSION" \
  || fail "explicit-version path did not acknowledge requested version: $RUN_OUT"
[ -x "$RUN_INSTALL_DIR/lpm" ] \
  || fail "explicit-version path did not produce executable at $RUN_INSTALL_DIR/lpm"

write_signed_release "$fdir" 'explicit-nightly-binary-bytes' "$NIGHTLY_VERSION"
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_VERSION="$NIGHTLY_VERSION" run_install_sh
unset LPM_INSTALL_VERSION
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] || fail "explicit nightly version failed with exit $RUN_RC; out: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Installing LPM CLI $NIGHTLY_VERSION (nightly channel)" \
  || fail "explicit nightly version did not infer the nightly channel: $RUN_OUT"

write_signed_release "$fdir" 'leading-zero-nightly-binary-bytes' "$LEADING_ZERO_NIGHTLY_VERSION"
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_VERSION="$LEADING_ZERO_NIGHTLY_VERSION" run_install_sh
unset LPM_INSTALL_VERSION
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] \
  || fail "semver-safe leading-zero nightly version failed with exit $RUN_RC; out: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Installing LPM CLI $LEADING_ZERO_NIGHTLY_VERSION (nightly channel)" \
  || fail "semver-safe leading-zero nightly version did not infer the nightly channel: $RUN_OUT"
rm -rf "$fdir"
pass "explicit stable and nightly versions install without latest-release API"

if [ "$HOST_OS" = "Darwin" ]; then
  fdir="$(mktemp -d)"
  write_signed_release "$fdir" 'pre-icon-bundle-binary-bytes' v0.76.5 0
  trap 'stop_server' EXIT
  start_server "$fdir"
  LPM_INSTALL_MIN_VERSION_OVERRIDE=1 LPM_INSTALL_VERSION="v0.76.5" run_install_sh
  unset LPM_INSTALL_VERSION LPM_INSTALL_MIN_VERSION_OVERRIDE
  stop_server
  trap - EXIT
  [ "$RUN_RC" -eq 0 ] \
    || fail "signed pre-icon macOS bundle failed with exit $RUN_RC; out: $RUN_OUT"
  [ -x "$RUN_INSTALL_DIR/lpm" ] \
    || fail "signed pre-icon macOS bundle did not install an executable"
  rm -rf "$fdir"
  pass "signed pre-icon macOS bundle remains installable"

  fdir="$(mktemp -d)"
  write_signed_release "$fdir" 'missing-icon-bundle-binary-bytes' v0.76.6 0
  trap 'stop_server' EXIT
  start_server "$fdir"
  LPM_INSTALL_MIN_VERSION_OVERRIDE=1 LPM_INSTALL_VERSION="v0.76.6" run_install_sh
  unset LPM_INSTALL_VERSION LPM_INSTALL_MIN_VERSION_OVERRIDE
  stop_server
  trap - EXIT
  [ "$RUN_RC" -ne 0 ] || fail "icon-bearing macOS release installed without its icon"
  echo "$RUN_OUT" | grep -q "must declare LPMCLI.icns" \
    || fail "missing icon declaration failure was unclear: $RUN_OUT"
  rm -rf "$fdir"
  pass "icon-bearing macOS release requires its declared icon"

  # The downloaded bundle must be LPM's notarized Developer ID code, and the
  # staged copy must carry its code and its stapled ticket.
  tool_state="$(mktemp -d)"
  fdir="$(mktemp -d)"
  printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
  write_release_asset "$fdir" 'bundle-validation-binary-bytes'
  sha="$($SHA_TOOL "$fdir/$RELEASE_ASSET" | awk '{print $1}')"
  printf '%s  %s\n' "$sha" "$RELEASE_ASSET" > "$fdir/SHA256SUMS.txt"
  printf 'dummy-sigstore-bundle' > "$fdir/SHA256SUMS.txt.sigstore"
  run_with_tool_state() {
    trap 'stop_server' EXIT
    start_server "$fdir"
    LPM_TEST_TOOL_STATE="$tool_state" run_install_sh
    stop_server
    trap - EXIT
  }

  harness_openssl_conf="${OPENSSL_CONF-}"
  export OPENSSL_CONF="$tool_state/openssl3.cnf"
  run_with_tool_state
  if [ -n "$harness_openssl_conf" ]; then OPENSSL_CONF="$harness_openssl_conf"; else unset OPENSSL_CONF; fi
  [ "$RUN_RC" -eq 0 ] || fail "an OPENSSL_CONF in the environment failed the install with exit $RUN_RC: $RUN_OUT"
  [ -L "$RUN_INSTALL_DIR/lpm" ] || fail "an OPENSSL_CONF in the environment kept lpm from being installed"
  pass "macOS install decodes the provisioning profile whatever OPENSSL_CONF says"

  : > "$tool_state/profile-not-written"
  run_with_tool_state
  rm -f "$tool_state/profile-not-written"
  [ "$RUN_RC" -ne 0 ] || fail "a provisioning profile openssl didn't decode must fail the install"
  echo "$RUN_OUT" | grep -q "downloaded LPM CLI.app has an unreadable provisioning profile" \
    || fail "a provisioning profile openssl didn't decode was reported as something else: $RUN_OUT"
  [ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a provisioning profile openssl didn't decode must not install anything"
  pass "macOS install refuses a provisioning profile openssl exits 0 without decoding"

  : > "$tool_state/unsatisfied-requirement"
  run_with_tool_state
  rm -f "$tool_state/unsatisfied-requirement"
  [ "$RUN_RC" -ne 0 ] || fail "a bundle that isn't LPM's notarized Developer ID code must fail the install"
  echo "$RUN_OUT" | grep -q "downloaded LPM CLI.app failed code-signature and notarization validation" \
    || fail "a bundle that isn't LPM's notarized Developer ID code was reported as something else: $RUN_OUT"
  [ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a bundle that isn't LPM's notarized Developer ID code must not install anything"
  pass "macOS install refuses a bundle that isn't LPM's notarized Developer ID code"

  printf '%s' 'a1b2c3d4e5f60718293a4b5c6d7e8f9001122334' > "$tool_state/staged-cdhash"
  run_with_tool_state
  rm -f "$tool_state/staged-cdhash"
  [ "$RUN_RC" -ne 0 ] || fail "a staged copy with different code must fail the install"
  echo "$RUN_OUT" | grep -q "staged LPM CLI.app differs from the downloaded bundle that was validated" \
    || fail "a staged copy with different code was reported as something else: $RUN_OUT"
  [ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a staged copy with different code must not install anything"
  pass "macOS install rejects a staged copy whose code differs from the validated download"

  : > "$tool_state/tamper-staged-ticket"
  run_with_tool_state
  rm -f "$tool_state/tamper-staged-ticket"
  [ "$RUN_RC" -ne 0 ] || fail "a staged copy with a different ticket must fail the install"
  echo "$RUN_OUT" | grep -q "staged LPM CLI.app differs from the downloaded bundle that was validated" \
    || fail "a staged copy with a different ticket was reported as something else: $RUN_OUT"
  [ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a staged copy with a different ticket must not install anything"
  pass "macOS install rejects a staged copy whose stapled ticket differs from the validated download"

  rm -rf "$fdir" "$tool_state"
fi

# ── Case 10: manifest 404 fails closed ────────────────────────
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_release_asset "$fdir" 'placeholder'
printf 'bundle' > "$fdir/SHA256SUMS.txt.sigstore"
# Deliberately omit SHA256SUMS.txt — server returns 404.
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "missing-manifest must fail-closed; got exit 0 with out: $RUN_OUT"
echo "$RUN_OUT" | grep -q "does not ship a signed checksums manifest" \
  || fail "expected 'does not ship a signed checksums manifest': $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "missing-manifest must not install anything"
rm -rf "$fdir"
pass "manifest 404 fails closed"

# ── Case 8: bundle 404 installs through the SHA gate only ─────
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_release_asset "$fdir" 'placeholder'
sha="$($SHA_TOOL "$fdir/$RELEASE_ASSET" | awk '{print $1}')"
printf '%s  %s\n' "$sha" "$RELEASE_ASSET" > "$fdir/SHA256SUMS.txt"
# Bundle file omitted — 404.
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
# install.sh treats bundle 404 as a soft skip (cosign branch can't run);
# SHA gate still runs and passes against the matching manifest. This
# encodes the "bundle is opportunistic, manifest is the floor" contract.
[ "$RUN_RC" -eq 0 ] || fail "bundle-404 should still install via SHA-only path; got exit $RUN_RC: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Verified SHA-256:" \
  || fail "bundle-404 SHA-only path did not run: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Verified Sigstore" \
  && fail "bundle-404 should NOT claim Sigstore verification: $RUN_OUT"
[ -x "$RUN_INSTALL_DIR/lpm" ] || fail "bundle-404 SHA path did not install"
if [ "$HOST_OS" = "Darwin" ]; then
  echo "$RUN_OUT" | grep -q "publisher of this release wasn't verified" \
    && fail "macOS checks the publisher through Developer ID; no notice expected: $RUN_OUT"
else
  echo "$RUN_OUT" | grep -q "publisher of this release wasn't verified, because cosign isn't installed" \
    || fail "a Linux install without cosign must say the publisher wasn't verified: $RUN_OUT"
fi
rm -rf "$fdir"
pass "bundle 404 falls back to SHA-only floor"

# ── Case 9: SHA mismatch fails closed ─────────────────────────
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_release_asset "$fdir" 'real-bytes'
# Manifest lists a wrong SHA (all zeros) for the platform.
printf '%s  %s\n' "0000000000000000000000000000000000000000000000000000000000000000" "$RELEASE_ASSET" \
  > "$fdir/SHA256SUMS.txt"
printf 'bundle' > "$fdir/SHA256SUMS.txt.sigstore"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "SHA mismatch must fail-closed; got exit 0: $RUN_OUT"
echo "$RUN_OUT" | grep -q "SHA-256 mismatch" \
  || fail "expected 'SHA-256 mismatch': $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "SHA mismatch must not install"
rm -rf "$fdir"
pass "SHA mismatch fails closed"

# ── Case 10: missing platform entry in manifest ──────────────
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_release_asset "$fdir" 'real-bytes'
# Manifest enumerates SOME other platform but not the running one.
printf '0000000000000000000000000000000000000000000000000000000000000000  lpm-some-other-platform\n' \
  > "$fdir/SHA256SUMS.txt"
printf 'bundle' > "$fdir/SHA256SUMS.txt.sigstore"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "missing-platform-entry must fail-closed; got exit 0: $RUN_OUT"
echo "$RUN_OUT" | grep -q "manifest .*enumerate" \
  || fail "expected a manifest enumeration error: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "missing-platform-entry must not install"
rm -rf "$fdir"
pass "missing platform entry fails closed"

# ── Case 11: LPM_INSTALL_INSECURE=1 bypasses missing manifest ─
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_release_asset "$fdir" 'unsigned-bytes'
# Deliberately no manifest.
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_INSECURE=1 run_install_sh
stop_server
trap - EXIT
unset LPM_INSTALL_INSECURE
[ "$RUN_RC" -eq 0 ] || fail "LPM_INSTALL_INSECURE=1 must succeed despite missing manifest; exit $RUN_RC: $RUN_OUT"
echo "$RUN_OUT" | grep -q "LPM_INSTALL_INSECURE=1" \
  || fail "expected loud WARN line referencing LPM_INSTALL_INSECURE=1: $RUN_OUT"
[ -x "$RUN_INSTALL_DIR/lpm" ] || fail "insecure opt-out should install"
rm -rf "$fdir"
pass "LPM_INSTALL_INSECURE=1 bypasses missing-manifest gate"

# ── Case 12: the security floor refuses older releases ───────
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "v0.90.0" > "$fdir/api.json"
write_signed_release "$fdir" 'below-floor-binary-bytes' v0.90.0
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "a release below the floor must be refused: $RUN_OUT"
echo "$RUN_OUT" | grep -q "detected version v0.90.0 is below the minimum supported v0.91.0" \
  || fail "floor refusal did not name both versions: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Fetching signed checksums manifest" \
  && fail "floor refusal must come before any release download: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "floor refusal must not install anything"
rm -rf "$fdir"
pass "security floor refuses releases older than v0.91.0 before downloading"

# ── Case 13: LPM_INSTALL_REQUIRE_SIGSTORE=1 refuses unverifiable installs
release_commit="1e98fb8efbcc00f620678fc8091b512ed503768f"
fdir="$(mktemp -d)"
printf '{"tag_name": "%s", "target_commitish": "%s"}\n' "$FIXTURE_VERSION" "$release_commit" > "$fdir/api.json"
write_signed_release "$fdir" 'require-sigstore-binary-bytes' "$FIXTURE_VERSION"
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_REQUIRE_SIGSTORE=1 run_install_sh
unset LPM_INSTALL_REQUIRE_SIGSTORE
[ "$RUN_RC" -ne 0 ] || fail "LPM_INSTALL_REQUIRE_SIGSTORE=1 without cosign must fail: $RUN_OUT"
echo "$RUN_OUT" | grep -q "LPM_INSTALL_REQUIRE_SIGSTORE=1 needs cosign on PATH" \
  || fail "missing-cosign refusal was unclear: $RUN_OUT"
echo "$RUN_OUT" | grep -q "Fetching signed checksums manifest" \
  && fail "missing-cosign refusal must come before any download: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "missing-cosign refusal must not install anything"

LPM_INSTALL_REQUIRE_SIGSTORE=1 LPM_INSTALL_INSECURE=1 run_install_sh
unset LPM_INSTALL_REQUIRE_SIGSTORE LPM_INSTALL_INSECURE
[ "$RUN_RC" -ne 0 ] || fail "LPM_INSTALL_REQUIRE_SIGSTORE=1 with LPM_INSTALL_INSECURE=1 must fail: $RUN_OUT"
echo "$RUN_OUT" | grep -q "asks for the signature check that LPM_INSTALL_INSECURE=1 skips" \
  || fail "contradictory settings refusal was unclear: $RUN_OUT"

LPM_INSTALL_REQUIRE_SIGSTORE=yes run_install_sh
unset LPM_INSTALL_REQUIRE_SIGSTORE
[ "$RUN_RC" -ne 0 ] || fail "LPM_INSTALL_REQUIRE_SIGSTORE accepts only 0 or 1: $RUN_OUT"

cosign_state="$(mktemp -d)"
cat > "$CLEAN_PATH_DIR/cosign" <<'COSIGN'
#!/bin/sh
printf '%s\n' "$@" > "$LPM_TEST_TOOL_STATE/cosign-args"
exit 0
COSIGN
chmod +x "$CLEAN_PATH_DIR/cosign"
LPM_TEST_TOOL_STATE="$cosign_state" LPM_INSTALL_REQUIRE_SIGSTORE=1 run_install_sh
unset LPM_TEST_TOOL_STATE LPM_INSTALL_REQUIRE_SIGSTORE
[ "$RUN_RC" -eq 0 ] || fail "LPM_INSTALL_REQUIRE_SIGSTORE=1 with a verified bundle must install: $RUN_OUT"
[ -s "$cosign_state/cosign-args" ] || fail "LPM_INSTALL_REQUIRE_SIGSTORE=1 did not run cosign"
echo "$RUN_OUT" | grep -q "Verified Sigstore signature on manifest" \
  || fail "strict install did not report the Sigstore verification: $RUN_OUT"
# cosign must hold the exact stable identity, bound to the release's commit.
cosign_args="$(tr '\n' ' ' < "$cosign_state/cosign-args")"
for expected in \
  "--certificate-identity https://github.com/lpm-dev/rust-client/.github/workflows/release.yml@refs/heads/main " \
  "--certificate-oidc-issuer https://token.actions.githubusercontent.com " \
  "--certificate-github-workflow-repository lpm-dev/rust-client " \
  "--certificate-github-workflow-ref refs/heads/main " \
  "--certificate-github-workflow-trigger workflow_dispatch " \
  "--certificate-github-workflow-sha $release_commit "
do
  case "$cosign_args" in
    *"$expected"*) ;;
    *) fail "stable cosign check is missing '$expected': $cosign_args" ;;
  esac
done
case "$cosign_args" in
  *regexp*) fail "cosign must match the exact identity, not a pattern: $cosign_args" ;;
esac

# Releases up to v0.76.5 were signed from their own tag by a tag push.
write_signed_release "$fdir" 'tag-signed-binary-bytes' v0.76.5
LPM_TEST_TOOL_STATE="$cosign_state" LPM_INSTALL_MIN_VERSION_OVERRIDE=1 LPM_INSTALL_VERSION=v0.76.5 \
  run_install_sh
unset LPM_TEST_TOOL_STATE LPM_INSTALL_MIN_VERSION_OVERRIDE LPM_INSTALL_VERSION
[ "$RUN_RC" -eq 0 ] || fail "a tag-signed release must verify with its tag identity: $RUN_OUT"
cosign_args="$(tr '\n' ' ' < "$cosign_state/cosign-args")"
for expected in \
  "--certificate-identity https://github.com/lpm-dev/rust-client/.github/workflows/release.yml@refs/tags/v0.76.5 " \
  "--certificate-github-workflow-ref refs/tags/v0.76.5 " \
  "--certificate-github-workflow-trigger push "
do
  case "$cosign_args" in
    *"$expected"*) ;;
    *) fail "tag-signed cosign check is missing '$expected': $cosign_args" ;;
  esac
done

# A nightly comes from main, started by the schedule or by hand.
write_signed_release "$fdir" 'nightly-signer-binary-bytes' "$NIGHTLY_VERSION"
LPM_TEST_TOOL_STATE="$cosign_state" LPM_INSTALL_VERSION="$NIGHTLY_VERSION" run_install_sh
unset LPM_TEST_TOOL_STATE LPM_INSTALL_VERSION
[ "$RUN_RC" -eq 0 ] || fail "a nightly must verify with the main identity: $RUN_OUT"
cosign_args="$(tr '\n' ' ' < "$cosign_state/cosign-args")"
case "$cosign_args" in
  *"--certificate-identity https://github.com/lpm-dev/rust-client/.github/workflows/release.yml@refs/heads/main "*) ;;
  *) fail "nightly cosign check must hold the main identity: $cosign_args" ;;
esac
case "$cosign_args" in
  *"--certificate-github-workflow-trigger schedule "*) ;;
  *) fail "a nightly is first checked as a scheduled run: $cosign_args" ;;
esac
write_signed_release "$fdir" 'require-sigstore-binary-bytes' "$FIXTURE_VERSION"

rm -f "$fdir/SHA256SUMS.txt.sigstore" "$cosign_state/cosign-args"
LPM_TEST_TOOL_STATE="$cosign_state" LPM_INSTALL_REQUIRE_SIGSTORE=1 run_install_sh
unset LPM_TEST_TOOL_STATE LPM_INSTALL_REQUIRE_SIGSTORE
[ "$RUN_RC" -ne 0 ] || fail "LPM_INSTALL_REQUIRE_SIGSTORE=1 must refuse a release without a bundle: $RUN_OUT"
echo "$RUN_OUT" | grep -q "has no Sigstore bundle" \
  || fail "missing-bundle refusal was unclear: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "missing-bundle refusal must not install anything"
stop_server
trap - EXIT
rm -f "$CLEAN_PATH_DIR/cosign"
rm -rf "$fdir" "$cosign_state"
pass "LPM_INSTALL_REQUIRE_SIGSTORE=1 refuses installs cosign can't verify"

# ── Case 14: a binary that reports another version is refused ──
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_signed_release "$fdir" 'current-binary-bytes' "$FIXTURE_VERSION"
existing_home="$(mktemp -d)"
trap 'stop_server' EXIT
start_server "$fdir"
RUN_INSTALL_ROOT_OVERRIDE="$existing_home" run_install_sh
[ "$RUN_RC" -eq 0 ] || fail "baseline install for the version check failed: $RUN_OUT"
existing_sha="$($SHA_TOOL "$RUN_INSTALL_DIR/lpm" | awk '{print $1}')"
# An authentic manifest and binary of another release, served under this
# release's path.
write_signed_release "$fdir" 'other-release-binary-bytes' v0.86.9
RUN_INSTALL_ROOT_OVERRIDE="$existing_home" run_install_sh
unset RUN_INSTALL_ROOT_OVERRIDE
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "a binary reporting another version must be refused: $RUN_OUT"
echo "$RUN_OUT" | grep -q "the downloaded binary reports 'lpm 0.86.9', but the release is $FIXTURE_VERSION" \
  || fail "version mismatch refusal was unclear: $RUN_OUT"
[ "$($SHA_TOOL "$RUN_INSTALL_DIR/lpm" | awk '{print $1}')" = "$existing_sha" ] \
  || fail "a refused binary replaced the existing installation"
leftovers="$(find "$existing_home/.lpm" \( -name '.lpm.new.*' -o -name '.lpm-install.*' \) -print | head -1)"
[ -z "$leftovers" ] || fail "a refused install left staging files behind: $leftovers"
rm -rf "$fdir" "$existing_home"
pass "a binary that reports another version is refused before install"

# ── Case 15: a prerelease of the floor version is below the floor ──
fdir="$(mktemp -d)"
floor_nightly="0.91.0-nightly.20261224.320.48ff10d"
printf '{"version": "%s"}\n' "$floor_nightly" > "$fdir/api.json"
write_signed_release "$fdir" 'floor-nightly-binary-bytes' "v$floor_nightly"
trap 'stop_server' EXIT
start_server "$fdir"
LPM_INSTALL_CHANNEL=nightly run_install_sh
unset LPM_INSTALL_CHANNEL
[ "$RUN_RC" -ne 0 ] || fail "a nightly built before the floor release must be refused: $RUN_OUT"
echo "$RUN_OUT" | grep -q "The latest nightly, v$floor_nightly, was built before v0.91.0" \
  || fail "the nightly channel must say the latest nightly predates the floor: $RUN_OUT"
echo "$RUN_OUT" | grep -q "attack signal" \
  && fail "a nightly that predates the floor is not a tampering signal: $RUN_OUT"
LPM_INSTALL_VERSION="v$floor_nightly" run_install_sh
unset LPM_INSTALL_VERSION
[ "$RUN_RC" -ne 0 ] || fail "an explicit nightly built before the floor release must be refused: $RUN_OUT"
echo "$RUN_OUT" | grep -q "detected version v$floor_nightly is below the minimum supported v0.91.0" \
  || fail "floor refusal of an explicit nightly was unclear: $RUN_OUT"
stop_server
trap - EXIT
rm -rf "$fdir"
pass "a nightly of the floor version is below the floor"

# ── Case 16: with cosign installed, a release without a bundle is refused
fdir="$(mktemp -d)"
printf '{"tag_name": "%s", "target_commitish": "%s"}\n' "$FIXTURE_VERSION" "1e98fb8efbcc00f620678fc8091b512ed503768f" > "$fdir/api.json"
write_signed_release "$fdir" 'no-bundle-binary-bytes' "$FIXTURE_VERSION"
rm -f "$fdir/SHA256SUMS.txt.sigstore"
printf '#!/bin/sh\nexit 0\n' > "$CLEAN_PATH_DIR/cosign"
chmod +x "$CLEAN_PATH_DIR/cosign"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
rm -f "$CLEAN_PATH_DIR/cosign"
[ "$RUN_RC" -ne 0 ] || fail "with cosign installed, a release without a bundle must be refused: $RUN_OUT"
echo "$RUN_OUT" | grep -q "has no Sigstore bundle" \
  || fail "missing-bundle refusal was unclear: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "missing-bundle refusal must not install anything"
printf '503\n' > "$fdir/SHA256SUMS.txt.sigstore.STATUS"
printf '#!/bin/sh\nexit 0\n' > "$CLEAN_PATH_DIR/cosign"
chmod +x "$CLEAN_PATH_DIR/cosign"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
rm -f "$CLEAN_PATH_DIR/cosign"
[ "$RUN_RC" -ne 0 ] || fail "a bundle that failed to download must not be skipped: $RUN_OUT"
echo "$RUN_OUT" | grep -q "couldn't download the Sigstore bundle" \
  || fail "a failed bundle download must not be reported as a missing bundle: $RUN_OUT"
echo "$RUN_OUT" | grep -q "has no Sigstore bundle" \
  && fail "a failed bundle download is not a missing bundle: $RUN_OUT"
rm -rf "$fdir"
pass "with cosign installed, a release without a bundle is refused"

# ── Case 17: a binary that can't run is reported as such ─────
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_signed_release "$fdir" 'unrunnable-binary-bytes' "$FIXTURE_VERSION"
if [ "$HOST_OS" = "Darwin" ]; then
  fixture_app="$fdir/.bundle-fixture/LPM CLI.app"
  printf '#!/bin/sh\necho "cannot execute on this system" >&2\nexit 126\n' > "$fixture_app/Contents/MacOS/lpm-rs"
  rm -f "$fdir/$RELEASE_ASSET"
  ditto -c -k --keepParent "$fixture_app" "$fdir/$RELEASE_ASSET"
else
  printf '#!/bin/sh\necho "cannot execute on this system" >&2\nexit 126\n' > "$fdir/$RELEASE_ASSET"
fi
unrunnable_sha="$($SHA_TOOL "$fdir/$RELEASE_ASSET" | awk '{print $1}')"
printf '%s  %s\n' "$unrunnable_sha" "$RELEASE_ASSET" > "$fdir/SHA256SUMS.txt"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -ne 0 ] || fail "a binary that can't run must not be installed: $RUN_OUT"
echo "$RUN_OUT" | grep -q "couldn't run the downloaded binary to check its version" \
  || fail "an unrunnable binary must not be reported as another release: $RUN_OUT"
echo "$RUN_OUT" | grep -q "cannot execute on this system" \
  || fail "the binary's own error must be shown: $RUN_OUT"
if [ "$HOST_OS" = "Darwin" ]; then staged_parent=".lpm/libexec"; else staged_parent=".lpm/bin"; fi
echo "$RUN_OUT" | grep -q "$staged_parent doesn't allow running programs" \
  || fail "the message must name the directory the binary ran from: $RUN_OUT"
rm -rf "$fdir"
pass "a binary that can't run is reported as such"

if [ "$HOST_OS" = "Darwin" ]; then
  # ── Case 18: the pre-bundle macOS asset has no Developer ID check ──
  fdir="$(mktemp -d)"
  fixture_executable 'legacy-raw-binary-bytes' v0.75.0 > "$fdir/$PLATFORM"
  legacy_sha="$($SHA_TOOL "$fdir/$PLATFORM" | awk '{print $1}')"
  printf '%s  %s\n' "$legacy_sha" "$PLATFORM" > "$fdir/SHA256SUMS.txt"
  printf 'dummy-sigstore-bundle' > "$fdir/SHA256SUMS.txt.sigstore"
  trap 'stop_server' EXIT
  start_server "$fdir"
  LPM_INSTALL_MIN_VERSION_OVERRIDE=1 LPM_INSTALL_VERSION=v0.75.0 run_install_sh
  unset LPM_INSTALL_MIN_VERSION_OVERRIDE LPM_INSTALL_VERSION
  stop_server
  trap - EXIT
  [ "$RUN_RC" -eq 0 ] || fail "the pre-bundle macOS release must remain installable: $RUN_OUT"
  echo "$RUN_OUT" | grep -q "publisher of this release wasn't verified, because cosign isn't installed" \
    || fail "the pre-bundle macOS asset must say the publisher wasn't verified: $RUN_OUT"
  rm -rf "$fdir"
  pass "the pre-bundle macOS asset says when the publisher wasn't verified"
fi

# ── Case 20: an update notice after the version line is not a mismatch ──
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_signed_release "$fdir" 'notice-binary-bytes' "$FIXTURE_VERSION"
# This fixture prints its notice first unless asked for no update check,
# so it installs only when the installer sets LPM_NO_UPDATE_CHECK.
notice_executable=$(printf '#!/bin/sh\n# notice-binary-bytes\n[ -n "${LPM_NO_UPDATE_CHECK:-}" ] || echo '"'"'Update available: 0.92.0'"'"'\necho '"'"'lpm %s'"'"'\n' "${FIXTURE_VERSION#v}")
if [ "$HOST_OS" = "Darwin" ]; then
  fixture_app="$fdir/.bundle-fixture/LPM CLI.app"
  printf '%s\n' "$notice_executable" > "$fixture_app/Contents/MacOS/lpm-rs"
  rm -f "$fdir/$RELEASE_ASSET"
  ditto -c -k --keepParent "$fixture_app" "$fdir/$RELEASE_ASSET"
else
  printf '%s\n' "$notice_executable" > "$fdir/$RELEASE_ASSET"
fi
notice_sha="$($SHA_TOOL "$fdir/$RELEASE_ASSET" | awk '{print $1}')"
printf '%s  %s\n' "$notice_sha" "$RELEASE_ASSET" > "$fdir/SHA256SUMS.txt"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] || fail "a binary that also prints an update notice must install: $RUN_OUT"
rm -rf "$fdir"
pass "an update notice after the version line is not a mismatch"

# A binary from an earlier release ignores LPM_NO_UPDATE_CHECK.
fdir="$(mktemp -d)"
printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
write_signed_release "$fdir" 'stubborn-notice-binary-bytes' "$FIXTURE_VERSION"
notice_executable=$(printf '#!/bin/sh\n# stubborn-notice-binary-bytes\necho '"'"'lpm %s'"'"'\nprintf '"'"'\\nUpdate available: 0.92.0\\n'"'"'\n' "${FIXTURE_VERSION#v}")
if [ "$HOST_OS" = "Darwin" ]; then
  fixture_app="$fdir/.bundle-fixture/LPM CLI.app"
  printf '%s\n' "$notice_executable" > "$fixture_app/Contents/MacOS/lpm-rs"
  rm -f "$fdir/$RELEASE_ASSET"
  ditto -c -k --keepParent "$fixture_app" "$fdir/$RELEASE_ASSET"
else
  printf '%s\n' "$notice_executable" > "$fdir/$RELEASE_ASSET"
fi
notice_sha="$($SHA_TOOL "$fdir/$RELEASE_ASSET" | awk '{print $1}')"
printf '%s  %s\n' "$notice_sha" "$RELEASE_ASSET" > "$fdir/SHA256SUMS.txt"
trap 'stop_server' EXIT
start_server "$fdir"
run_install_sh
stop_server
trap - EXIT
[ "$RUN_RC" -eq 0 ] || fail "only the first line of --version names the version: $RUN_OUT"
rm -rf "$fdir"
pass "only the first line of --version names the version"

# ── Case 19: cosign's verdict and the signing identity's binding ──
signer_commit="1e98fb8efbcc00f620678fc8091b512ed503768f"
cosign_state="$(mktemp -d)"
cat > "$CLEAN_PATH_DIR/cosign" <<'COSIGN'
#!/bin/sh
printf '%s\n' "$@" > "$LPM_TEST_TOOL_STATE/cosign-args"
printf '%s\n' "$*" >> "$LPM_TEST_TOOL_STATE/cosign-calls"
case " $* " in
  *" --certificate-github-workflow-trigger ${LPM_TEST_COSIGN_REFUSED_TRIGGER:-none} "*) exit 1 ;;
esac
[ -z "${LPM_TEST_COSIGN_REFUSES:-}" ]
COSIGN
chmod +x "$CLEAN_PATH_DIR/cosign"
fdir="$(mktemp -d)"
printf '{"tag_name": "%s", "target_commitish": "%s"}\n' "$FIXTURE_VERSION" "$signer_commit" > "$fdir/api.json"
write_signed_release "$fdir" 'signer-binding-binary-bytes' "$FIXTURE_VERSION"
trap 'stop_server' EXIT
start_server "$fdir"

LPM_TEST_TOOL_STATE="$cosign_state" LPM_TEST_COSIGN_REFUSES=1 run_install_sh
unset LPM_TEST_TOOL_STATE LPM_TEST_COSIGN_REFUSES
[ "$RUN_RC" -ne 0 ] || fail "a signature cosign refused must stop the install: $RUN_OUT"
echo "$RUN_OUT" | grep -q "cosign refused the signature on SHA256SUMS.txt" \
  || fail "cosign refusal was unclear: $RUN_OUT"
[ ! -e "$RUN_INSTALL_DIR/lpm" ] || fail "a refused signature must not install anything"

for target in main ""; do
  if [ -n "$target" ]; then
    printf '{"tag_name": "%s", "target_commitish": "%s"}\n' "$FIXTURE_VERSION" "$target" > "$fdir/api.json"
  else
    printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
  fi
  rm -f "$cosign_state/cosign-args"
  LPM_TEST_TOOL_STATE="$cosign_state" run_install_sh
  unset LPM_TEST_TOOL_STATE
  [ "$RUN_RC" -ne 0 ] || fail "a latest release without its commit ('$target') must not be verified unbound: $RUN_OUT"
  echo "$RUN_OUT" | grep -q "doesn't name the commit" \
    || fail "unbound latest release refusal was unclear: $RUN_OUT"
  [ ! -e "$cosign_state/cosign-args" ] || fail "cosign ran without the release commit"
done

# An explicit version is never bound to a commit, whatever the caller's
# environment holds.
LPM_TEST_TOOL_STATE="$cosign_state" RELEASE_COMMIT="$signer_commit" LPM_INSTALL_VERSION="$FIXTURE_VERSION" \
  run_install_sh
unset LPM_TEST_TOOL_STATE RELEASE_COMMIT LPM_INSTALL_VERSION
[ "$RUN_RC" -eq 0 ] || fail "an explicit version must verify without a commit: $RUN_OUT"
case "$(tr '\n' ' ' < "$cosign_state/cosign-args")" in
  *--certificate-github-workflow-sha*) fail "an inherited RELEASE_COMMIT reached cosign" ;;
esac

# Most releases before v0.77.0 were signed from their tag by a tag push;
# v0.60.0, v0.61.0 and v0.68.0 were signed from main by hand.
write_signed_release "$fdir" 'main-signed-legacy-binary-bytes' v0.60.0
rm -f "$cosign_state/cosign-calls"
LPM_TEST_TOOL_STATE="$cosign_state" LPM_TEST_COSIGN_REFUSED_TRIGGER=push \
  LPM_INSTALL_MIN_VERSION_OVERRIDE=1 LPM_INSTALL_VERSION=v0.60.0 run_install_sh
unset LPM_TEST_TOOL_STATE LPM_TEST_COSIGN_REFUSED_TRIGGER LPM_INSTALL_MIN_VERSION_OVERRIDE LPM_INSTALL_VERSION
[ "$RUN_RC" -eq 0 ] || fail "a release before v0.77.0 signed from main must verify: $RUN_OUT"
[ "$(grep -c '' "$cosign_state/cosign-calls")" -eq 2 ] \
  || fail "a release before v0.77.0 has exactly two signing identities: $(cat "$cosign_state/cosign-calls")"
sed -n 1p "$cosign_state/cosign-calls" | grep -q -- '--certificate-identity https://github.com/lpm-dev/rust-client/.github/workflows/release.yml@refs/tags/v0.60.0 .*--certificate-github-workflow-trigger push ' \
  || fail "a release before v0.77.0 is first checked against its tag"
sed -n 2p "$cosign_state/cosign-calls" | grep -q -- '--certificate-identity https://github.com/lpm-dev/rust-client/.github/workflows/release.yml@refs/heads/main .*--certificate-github-workflow-trigger workflow_dispatch ' \
  || fail "a release before v0.77.0 is then checked as signed from main by hand"

# A nightly is scheduled or started by hand, and nothing else.
write_signed_release "$fdir" 'nightly-trigger-binary-bytes' "$NIGHTLY_VERSION"
rm -f "$cosign_state/cosign-calls"
LPM_TEST_TOOL_STATE="$cosign_state" LPM_TEST_COSIGN_REFUSED_TRIGGER=schedule LPM_INSTALL_VERSION="$NIGHTLY_VERSION" \
  run_install_sh
unset LPM_TEST_TOOL_STATE LPM_TEST_COSIGN_REFUSED_TRIGGER LPM_INSTALL_VERSION
[ "$RUN_RC" -eq 0 ] || fail "a nightly started by hand must verify: $RUN_OUT"
[ "$(grep -c '' "$cosign_state/cosign-calls")" -eq 2 ] \
  || fail "a nightly has exactly two signing identities: $(cat "$cosign_state/cosign-calls")"
sed -n 1p "$cosign_state/cosign-calls" | grep -q -- '--certificate-github-workflow-trigger schedule ' \
  || fail "a nightly must first be checked as a scheduled run"
sed -n 2p "$cosign_state/cosign-calls" | grep -q -- '--certificate-github-workflow-trigger workflow_dispatch ' \
  || fail "a nightly must then be checked as a run started by hand"
rm -f "$cosign_state/cosign-calls"
LPM_TEST_TOOL_STATE="$cosign_state" LPM_TEST_COSIGN_REFUSES=1 LPM_INSTALL_VERSION="$NIGHTLY_VERSION" \
  run_install_sh
unset LPM_TEST_TOOL_STATE LPM_TEST_COSIGN_REFUSES LPM_INSTALL_VERSION
[ "$RUN_RC" -ne 0 ] || fail "a nightly no identity verifies must be refused: $RUN_OUT"
[ "$(grep -c '' "$cosign_state/cosign-calls")" -eq 2 ] \
  || fail "a nightly is tried as scheduled and as started by hand, and nothing else: $(cat "$cosign_state/cosign-calls")"

stop_server
trap - EXIT
rm -f "$CLEAN_PATH_DIR/cosign"
rm -rf "$fdir" "$cosign_state"
pass "cosign's verdict decides, and the signing identity is bound as each release allows"

if [ "$HOST_OS" = "Darwin" ]; then
  # ── Case 21: Rosetta on Apple Silicon installs the Apple Silicon bundle ──
  rosetta_tools="$(mktemp -d)"
  cat > "$rosetta_tools/sysctl-rosetta" <<'EOF'
#!/bin/sh
[ "$1" = "-in" ] && [ "$2" = "sysctl.proc_translated" ] || exit 1
echo 1
EOF
  cat > "$rosetta_tools/sysctl-intel" <<'EOF'
#!/bin/sh
[ "$1" = "-in" ] && [ "$2" = "sysctl.proc_translated" ] || exit 1
echo 0
EOF
  cat > "$rosetta_tools/uname-x64" <<'EOF'
#!/bin/sh
case "${1:-}" in
  -s) echo Darwin ;;
  -m) echo x86_64 ;;
  *) /usr/bin/uname "$@" ;;
esac
EOF
  cat > "$rosetta_tools/node-arm64" <<'EOF'
#!/bin/sh
echo arm64
EOF
  cat > "$rosetta_tools/node-x64" <<'EOF'
#!/bin/sh
echo x64
EOF
  chmod +x \
    "$rosetta_tools/sysctl-rosetta" \
    "$rosetta_tools/sysctl-intel" \
    "$rosetta_tools/uname-x64" \
    "$rosetta_tools/node-arm64" \
    "$rosetta_tools/node-x64"

  # Server publishes ONLY lpm-darwin-arm64.zip: a Rosetta x86_64 shell with no
  # node (or an arm64 node) on PATH must promote to darwin-arm64.
  fdir="$(mktemp -d)"
  printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
  saved_asset="$RELEASE_ASSET"
  RELEASE_ASSET="lpm-darwin-arm64.zip"
  write_signed_release "$fdir" 'rosetta-promoted-arm64-bytes' "$FIXTURE_VERSION"
  RELEASE_ASSET="$saved_asset"
  trap 'stop_server' EXIT
  start_server "$fdir"

  saved_uname_target="$(readlink "$CLEAN_PATH_DIR/uname")"
  ln -sf "$rosetta_tools/uname-x64" "$CLEAN_PATH_DIR/uname"
  LPM_INSTALL_TEST_SYSCTL="$rosetta_tools/sysctl-rosetta" run_install_sh
  unset LPM_INSTALL_TEST_SYSCTL
  [ "$RUN_RC" -eq 0 ] || fail "Rosetta without node must install lpm-darwin-arm64.zip: $RUN_OUT"
  echo "$RUN_OUT" | grep -q "for Darwin/arm64" \
    || fail "Rosetta without node must report Darwin/arm64: $RUN_OUT"

  ln -sf "$rosetta_tools/node-arm64" "$CLEAN_PATH_DIR/node"
  LPM_INSTALL_TEST_SYSCTL="$rosetta_tools/sysctl-rosetta" run_install_sh
  unset LPM_INSTALL_TEST_SYSCTL
  rm -f "$CLEAN_PATH_DIR/node"
  ln -sf "$saved_uname_target" "$CLEAN_PATH_DIR/uname"

  [ "$RUN_RC" -eq 0 ] || fail "Rosetta with arm64 node must install lpm-darwin-arm64.zip: $RUN_OUT"
  echo "$RUN_OUT" | grep -q "for Darwin/arm64" \
    || fail "Rosetta with arm64 node must report Darwin/arm64: $RUN_OUT"

  if [ "$(uname -m)" = "arm64" ] && /usr/bin/arch -x86_64 /usr/bin/true 2>/dev/null; then
    rosetta_home="$(mktemp -d)"
    set +e
    real_rosetta_out="$(
      PATH="$CLEAN_PATH_DIR" \
      LPM_INSTALL_TEST_API_URL="http://127.0.0.1:$SERVER_PORT/api.json" \
      LPM_INSTALL_TEST_DOWNLOAD_BASE="http://127.0.0.1:$SERVER_PORT" \
      LPM_INSTALL_TEST_CODESIGN="$CLEAN_PATH_DIR/codesign" \
      LPM_INSTALL_TEST_OPENSSL="$CLEAN_PATH_DIR/openssl" \
      HOME="$rosetta_home" \
      CURL_HOME="$rosetta_home" \
      /usr/bin/arch -x86_64 /bin/sh "$INSTALL_SH" 2>&1
    )"
    real_rosetta_rc=$?
    set -e
    rm -rf "$rosetta_home"
    [ "$real_rosetta_rc" -eq 0 ] || fail "real arch -x86_64 shell must install lpm-darwin-arm64.zip: $real_rosetta_out"
    echo "$real_rosetta_out" | grep -q "for Darwin/arm64" \
      || fail "real arch -x86_64 install must report Darwin/arm64: $real_rosetta_out"
  fi
  stop_server
  trap - EXIT
  rm -rf "$fdir"

  # Server publishes ONLY lpm-darwin-x64.zip: both a Rosetta shell with x64
  # node on PATH and a native Intel Mac (proc_translated=0) must keep x64.
  fdir="$(mktemp -d)"
  printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$fdir/api.json"
  saved_asset="$RELEASE_ASSET"
  RELEASE_ASSET="lpm-darwin-x64.zip"
  write_signed_release "$fdir" 'native-intel-x64-bytes' "$FIXTURE_VERSION"
  RELEASE_ASSET="$saved_asset"
  trap 'stop_server' EXIT
  start_server "$fdir"

  saved_uname_target="$(readlink "$CLEAN_PATH_DIR/uname")"
  ln -sf "$rosetta_tools/uname-x64" "$CLEAN_PATH_DIR/uname"
  ln -sf "$rosetta_tools/node-x64" "$CLEAN_PATH_DIR/node"
  LPM_INSTALL_TEST_SYSCTL="$rosetta_tools/sysctl-rosetta" run_install_sh
  unset LPM_INSTALL_TEST_SYSCTL
  rm -f "$CLEAN_PATH_DIR/node"
  [ "$RUN_RC" -eq 0 ] || fail "Rosetta with x64 node must stay on lpm-darwin-x64.zip: $RUN_OUT"
  echo "$RUN_OUT" | grep -q "for Darwin/x86_64" \
    || fail "Rosetta with x64 node must report Darwin/x86_64: $RUN_OUT"
  echo "$RUN_OUT" | grep -q "Node.js on PATH is x64" \
    || fail "Rosetta with x64 node must explain why x64 was kept: $RUN_OUT"

  LPM_INSTALL_TEST_SYSCTL="$rosetta_tools/sysctl-intel" run_install_sh
  unset LPM_INSTALL_TEST_SYSCTL
  ln -sf "$saved_uname_target" "$CLEAN_PATH_DIR/uname"
  stop_server
  trap - EXIT
  rm -rf "$fdir"

  [ "$RUN_RC" -eq 0 ] || fail "native Intel Mac must install lpm-darwin-x64.zip: $RUN_OUT"
  echo "$RUN_OUT" | grep -q "for Darwin/x86_64" \
    || fail "native Intel Mac install must report Darwin/x86_64: $RUN_OUT"
  if echo "$RUN_OUT" | grep -q "Rosetta"; then
    fail "native Intel Mac must not print a Rosetta notice: $RUN_OUT"
  fi

  # LPM_INSTALL_TEST_SYSCTL must be rejected outside loopback test runs.
  set +e
  ungated_out="$(PATH="$CLEAN_PATH_DIR" LPM_INSTALL_TEST_SYSCTL="$rosetta_tools/sysctl-rosetta" sh "$INSTALL_SH" 2>&1)"
  ungated_rc=$?
  set -e
  [ "$ungated_rc" -ne 0 ] || fail "LPM_INSTALL_TEST_SYSCTL without loopback endpoints must fail: $ungated_out"
  echo "$ungated_out" | grep -q "macOS tool overrides require both loopback test endpoints" \
    || fail "ungated LPM_INSTALL_TEST_SYSCTL error was unclear: $ungated_out"

  rm -rf "$rosetta_tools"
  pass "Rosetta on Apple Silicon installs darwin-arm64 while native Intel keeps darwin-x64"
fi

if [ "$HOST_OS" = "Darwin" ]; then
  echo
  echo "Case 21: macOS desktop install enables Start at login and starts the menu bar quietly"
  build_clean_path
  menubar_root="$(mktemp -d)"
  menubar_fdir="$menubar_root/fixture"
  menubar_state="$menubar_root/state"
  menubar_homes="$menubar_root/homes"
  mkdir -p "$menubar_fdir" "$menubar_state" "$menubar_homes"
  printf '{"tag_name": "%s"}\n' "$FIXTURE_VERSION" > "$menubar_fdir/api.json"
  menubar_bundle_root="$menubar_fdir/.bundle-fixture"
  menubar_app="$menubar_bundle_root/LPM CLI.app"
  mkdir -p "$menubar_app/Contents/MacOS" "$menubar_app/Contents/Resources" "$menubar_app/Contents/_CodeSignature"
  cat > "$menubar_app/Contents/MacOS/lpm-rs" <<EOF
#!/bin/sh
if [ "\$1" = "--version" ]; then
  echo "lpm ${FIXTURE_VERSION#v}"
  exit 0
fi
printf '%s\n' "\$*" >> "$menubar_state/invocations.log"
mode="\$(cat "$menubar_state/mode" 2>/dev/null || echo started)"
if [ "\$mode" = "fail" ]; then
  exit 2
fi
if [ "\$mode" = "opted_out" ]; then
  printf '{"schema_version":1,"success":true,"command":"sessions autostart","action":"on","enabled":false,"opted_out":true,"menu_status":"opted_out"}\n'
  exit 0
fi
printf '{"schema_version":1,"success":true,"command":"sessions autostart","action":"on","enabled":true,"menu_status":"%s"}\n' "\$mode"
EOF
  chmod 755 "$menubar_app/Contents/MacOS/lpm-rs"
  printf '<plist><dict><key>CFBundleIdentifier</key><string>dev.lpm.cli</string><key>CFBundleIconFile</key><string>LPMCLI.icns</string><key>LSMinimumSystemVersion</key><string>15.0</string></dict></plist>\n' \
    > "$menubar_app/Contents/Info.plist"
  printf 'fixture-profile' > "$menubar_app/Contents/embedded.provisionprofile"
  printf 'fixture-notarization-ticket' > "$menubar_app/Contents/CodeResources"
  printf 'fixture-icon' > "$menubar_app/Contents/Resources/LPMCLI.icns"
  printf 'fixture-signature' > "$menubar_app/Contents/_CodeSignature/CodeResources"
  ditto -c -k --keepParent "$menubar_app" "$menubar_fdir/$RELEASE_ASSET"
  menubar_sha="$($SHA_TOOL "$menubar_fdir/$RELEASE_ASSET" | awk '{print $1}')"
  printf '%s  %s\n' "$menubar_sha" "$RELEASE_ASSET" > "$menubar_fdir/SHA256SUMS.txt"
  printf 'dummy-sigstore-bundle' > "$menubar_fdir/SHA256SUMS.txt.sigstore"

  trap 'stop_server; rm -rf "$menubar_root" "$CLEAN_PATH_DIR"' EXIT
  start_server "$menubar_fdir"

  # 1) Interactive macOS desktop enables autostart + starts menu bar quietly.
  printf 'started' > "$menubar_state/mode"
  : > "$menubar_state/invocations.log"
  mkdir -p "$menubar_homes/desktop"
  RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/desktop" \
    CI="" GITHUB_ACTIONS="" SSH_CONNECTION="" SSH_CLIENT="" SSH_TTY="" LPM_NO_MENUBAR="" \
    LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 run_install_sh
  [ "$RUN_RC" -eq 0 ] || fail "macOS desktop install failed: $RUN_OUT"
  grep -Fqx "sessions autostart on --if-unset --start --json" "$menubar_state/invocations.log" \
    || fail "expected install.sh to invoke sessions autostart on --if-unset --start --json: $(cat "$menubar_state/invocations.log")"
  echo "$RUN_OUT" | grep -Fq "Menu bar: LPM is running in your menu bar and set to start at login." \
    || fail "expected clear Menu bar output line: $RUN_OUT"
  echo "$RUN_OUT" | grep -Fq "lpm sessions autostart off" \
    || fail "expected disable instructions in install.sh output: $RUN_OUT"

  # 2) Active tunnels or legacy unknown-tunnel menus defer restart with a clear message.
  for defer_mode in deferred_active_tunnels deferred_unknown_tunnels; do
    printf '%s' "$defer_mode" > "$menubar_state/mode"
    : > "$menubar_state/invocations.log"
    mkdir -p "$menubar_homes/$defer_mode"
    RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/$defer_mode" \
      CI="" GITHUB_ACTIONS="" SSH_CONNECTION="" SSH_CLIENT="" SSH_TTY="" LPM_NO_MENUBAR="" \
      LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 run_install_sh
    [ "$RUN_RC" -eq 0 ] || fail "$defer_mode install failed: $RUN_OUT"
    echo "$RUN_OUT" | grep -Fq "preserve active tunnels" \
      || fail "expected deferred tunnels message for $defer_mode: $RUN_OUT"
  done

  # 3) start_failed still prints that Start at login is enabled and how to disable.
  printf 'start_failed' > "$menubar_state/mode"
  : > "$menubar_state/invocations.log"
  mkdir -p "$menubar_homes/start_failed"
  RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/start_failed" \
    CI="" GITHUB_ACTIONS="" SSH_CONNECTION="" SSH_CLIENT="" SSH_TTY="" LPM_NO_MENUBAR="" \
    LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 run_install_sh
  [ "$RUN_RC" -eq 0 ] || fail "start_failed install failed: $RUN_OUT"
  echo "$RUN_OUT" | grep -Fq "Menu bar: Set to start at login, but could not launch right now" \
    || fail "expected start_failed notice: $RUN_OUT"
  echo "$RUN_OUT" | grep -Fq "lpm sessions autostart off" \
    || fail "expected disable instructions on start_failed: $RUN_OUT"

  # 4) opted_out stays quiet and respects previous user choice.
  printf 'opted_out' > "$menubar_state/mode"
  : > "$menubar_state/invocations.log"
  mkdir -p "$menubar_homes/opted_out"
  RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/opted_out" \
    CI="" GITHUB_ACTIONS="" SSH_CONNECTION="" SSH_CLIENT="" SSH_TTY="" LPM_NO_MENUBAR="" \
    LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 run_install_sh
  [ "$RUN_RC" -eq 0 ] || fail "opted_out install failed: $RUN_OUT"
  if echo "$RUN_OUT" | grep -Fq "Menu bar:"; then
    fail "opted_out must not print Menu bar output: $RUN_OUT"
  fi

  # 5) LPM_NO_MENUBAR=1, CI=1, and SSH_CONNECTION skip menubar setup.
  printf 'started' > "$menubar_state/mode"
  for skip_case in no-menubar ci ssh; do
    : > "$menubar_state/invocations.log"
    mkdir -p "$menubar_homes/$skip_case"
    case "$skip_case" in
      no-menubar) RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/$skip_case" CI="" GITHUB_ACTIONS="" SSH_CONNECTION="" SSH_CLIENT="" SSH_TTY="" LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 LPM_NO_MENUBAR=1 run_install_sh ;;
      ci)         RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/$skip_case" GITHUB_ACTIONS="" SSH_CONNECTION="" SSH_CLIENT="" SSH_TTY="" LPM_NO_MENUBAR="" LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 CI=1 run_install_sh ;;
      ssh)        RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/$skip_case" CI="" GITHUB_ACTIONS="" SSH_CLIENT="" SSH_TTY="" LPM_NO_MENUBAR="" LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 SSH_CONNECTION="1.2.3.4 1 2 3" run_install_sh ;;
    esac
    [ "$RUN_RC" -eq 0 ] || fail "skip case $skip_case failed: $RUN_OUT"
    [ ! -s "$menubar_state/invocations.log" ] \
      || fail "skip case $skip_case must not invoke sessions autostart: $(cat "$menubar_state/invocations.log")"
    if echo "$RUN_OUT" | grep -Fq "Menu bar:"; then
      fail "skip case $skip_case must not print Menu bar output: $RUN_OUT"
    fi
  done

  # 6) Failure (e.g. older pinned version without autostart) is non-fatal.
  printf 'fail' > "$menubar_state/mode"
  : > "$menubar_state/invocations.log"
  mkdir -p "$menubar_homes/fail"
  RUN_INSTALL_ROOT_OVERRIDE="$menubar_homes/fail" \
    CI="" GITHUB_ACTIONS="" SSH_CONNECTION="" SSH_CLIENT="" SSH_TTY="" LPM_NO_MENUBAR="" \
    LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 run_install_sh
  [ "$RUN_RC" -eq 0 ] || fail "menubar setup failure must be non-fatal: $RUN_OUT"
  if echo "$RUN_OUT" | grep -Fq "Menu bar:"; then
    fail "failed menubar setup must not print Menu bar output: $RUN_OUT"
  fi

  stop_server

  # 7) LPM_INSTALL_TEST_DESKTOP_MENUBAR must be rejected outside loopback test runs.
  set +e
  ungated_mb_out="$(PATH="$CLEAN_PATH_DIR" LPM_INSTALL_TEST_DESKTOP_MENUBAR=1 sh "$INSTALL_SH" 2>&1)"
  ungated_mb_rc=$?
  set -e
  [ "$ungated_mb_rc" -ne 0 ] || fail "ungated LPM_INSTALL_TEST_DESKTOP_MENUBAR must fail: $ungated_mb_out"
  echo "$ungated_mb_out" | grep -q "macOS tool overrides require both loopback test endpoints" \
    || fail "ungated LPM_INSTALL_TEST_DESKTOP_MENUBAR error was unclear: $ungated_mb_out"

  rm -rf "$menubar_root" "$CLEAN_PATH_DIR"
  trap - EXIT
  pass "macOS desktop install enables Start at login, honors opt-outs, and stays non-fatal"
fi

echo
for scenario in missing-fish-directory quoted-fish-path repeated-path-setup literal-shell-paths; do
  run_shell_setup_tests "$scenario"
done

echo "All install.sh harness tests passed."
