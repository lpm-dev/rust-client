#!/bin/bash

set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/bin"

# Windows runners carry `python`, the others `python3`.
python=python3
if ! "$python" -I -c '' >/dev/null 2>&1; then
  python=python
fi

# Runner images don't promise Info-ZIP: the Windows image dropped zipinfo
# with Git for Windows 2.56.1.windows.2. These stand-ins fail as a missing
# command would, so the script must not need either tool.
for tool in zipinfo unzip zip; do
  printf '#!/bin/bash\necho "%s: command not found" >&2\nexit 127\n' "$tool" > "$fixture/bin/$tool"
  chmod +x "$fixture/bin/$tool"
done

cat > "$fixture/bin/gh" <<'EOF'
#!/bin/bash
set -euo pipefail
test "$1" = api
if [ "$2" = --paginate ]; then
  test "$4" = "repos/lpm-dev/rust-client/actions/runs/123/artifacts?per_page=100"
  printf '%s\n' "$LPM_TEST_PAGES"
else
  test "$2" = repos/lpm-dev/rust-client/actions/artifacts/42/zip
  cat "$LPM_TEST_ARTIFACT_ARCHIVE"
fi
EOF
chmod +x "$fixture/bin/gh"
export PATH="$fixture/bin:$PATH"

cat > "$fixture/make-archive.py" <<'EOF'
import sys
import warnings
import zipfile

warnings.simplefilter('ignore')
with zipfile.ZipFile(sys.argv[1], 'w') as archive:
    for entry in filter(None, sys.stdin.read().splitlines()):
        name, _, content = entry.partition('=')
        # Store the name exactly: on Windows zipfile would store \ as /.
        info = zipfile.ZipInfo(name)
        info.filename = name
        archive.writestr(info, content)
EOF

# make_archive <archive> <name>=<content>...
# Entry names go through stdin: Git Bash rewrites arguments that start with
# / into Windows paths, which would turn /absolute.txt into C:/...
make_archive() {
  local archive=$1
  shift
  printf '%s\n' "$@" | "$python" -I "$fixture/make-archive.py" "$archive"
}

digest_of() {
  printf 'sha256:%s' "$(sha256sum "$1" | awk '{print $1}')"
}

download() {
  export LPM_TEST_ARTIFACT_ARCHIVE=$1
  bash "$repo_root/scripts/ci/download-verified-artifact.sh" lpm-dev/rust-client 42 "$2" "$3"
}

make_archive "$fixture/artifact.zip" "value.txt=verified" "nested/deeper/other.txt=also verified"
download "$fixture/artifact.zip" "$(digest_of "$fixture/artifact.zip")" "$fixture/output"
test "$(cat "$fixture/output/value.txt")" = verified
test "$(cat "$fixture/output/nested/deeper/other.txt")" = "also verified"

# expect_refusal <reason> <command>...: the command fails, says why, and
# doesn't crash on the way.
expect_refusal() {
  local reason=$1
  shift
  if "$@" 2>"$fixture/stderr"; then
    echo "accepted, though it should be refused for '$reason': $*" >&2
    exit 1
  fi
  if ! grep -qF -- "$reason" "$fixture/stderr" || grep -q Traceback "$fixture/stderr"; then
    echo "refused for the wrong reason, expected '$reason': $*" >&2
    cat "$fixture/stderr" >&2
    exit 1
  fi
}

# expect_absent <path>: a refused download left nothing behind.
expect_absent() {
  if [ -e "$1" ]; then
    echo "a refused download left $1 behind" >&2
    exit 1
  fi
}

expect_refusal "artifact digest mismatch" \
  download "$fixture/artifact.zip" "sha256:$(printf '0%.0s' {1..64})" "$fixture/mismatch"
expect_absent "$fixture/mismatch"

expect_refusal "artifact output directory already exists" \
  download "$fixture/artifact.zip" "$(digest_of "$fixture/artifact.zip")" "$fixture/output"

case_number=0
for entries in "../escape.txt=x" "/absolute.txt=x" "nested/../../escape.txt=x" 'back\slash.txt=x' "C:/drive.txt=x" \
  "same.txt=first same.txt=second" "same.txt=first SAME.txt=second" "./value.txt=x value.txt=y" \
  "folder=x folder/value.txt=y" "CON.txt=x" "value.txt:stream=x" "trailing.=x" "star*.txt=x"; do
  case_number=$((case_number + 1))
  archive="$fixture/unsafe-$case_number.zip"
  # Each case lists its entries separated by spaces; none may glob.
  set -f
  # shellcheck disable=SC2086
  make_archive "$archive" $entries
  set +f
  expect_refusal "the archive " download "$archive" "$(digest_of "$archive")" "$fixture/unsafe-output-$case_number"
  expect_absent "$fixture/unsafe-output-$case_number"
done

make_archive "$fixture/empty.zip"
expect_refusal "the archive holds nothing" download "$fixture/empty.zip" "$(digest_of "$fixture/empty.zip")" "$fixture/empty-output"
expect_absent "$fixture/empty-output"

export GITHUB_REPOSITORY=lpm-dev/rust-client GITHUB_RUN_ID=123 GITHUB_SHA=abc
export LPM_TEST_ARTIFACT_ARCHIVE="$fixture/artifact.zip"
artifact=$(jq -n --arg digest "$(digest_of "$fixture/artifact.zip")" '{name:"unsigned-mac", id:42, digest:$digest, expired:false, workflow_run:{id:123, head_sha:"abc"}}')
resolver="$repo_root/scripts/ci/download-run-artifact.sh"
export LPM_TEST_PAGES
LPM_TEST_PAGES="[{\"artifacts\":[]},{\"artifacts\":[$artifact]}]"
expect_refusal "Expected one immutable artifact" bash "$resolver" unsigned-mac "$fixture/replaced" 43
expect_absent "$fixture/replaced"
bash "$resolver" unsigned-mac "$fixture/resolved" 42
test "$(cat "$fixture/resolved/value.txt")" = verified
for filter in '.expired = true' '.workflow_run.id = 124' '.workflow_run.head_sha = "def"' '.name = "other"' '., .'; do
  LPM_TEST_PAGES=$(jq -c "[{artifacts:[$filter]}]" <<< "$artifact")
  expect_refusal "Expected one immutable artifact" bash "$resolver" unsigned-mac "$fixture/rejected" 42
  expect_absent "$fixture/rejected"
done

echo "verified artifact downloads pass"
