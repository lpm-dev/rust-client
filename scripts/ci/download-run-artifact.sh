#!/bin/bash
set -euo pipefail

name=${1:?artifact name}
output=${2:?output directory}
identity=$(gh api --paginate --slurp \
  "repos/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/artifacts?per_page=100" |
  jq -er --arg name "$name" --arg sha "$GITHUB_SHA" --argjson run "$GITHUB_RUN_ID" '
    [.[].artifacts[] | select(
      .name == $name and .expired == false and
      .workflow_run.id == $run and .workflow_run.head_sha == $sha
    )] | if length == 1 then .[0] | [.id, .digest] | @tsv
         else error("Expected one immutable artifact named " + $name) end')
IFS=$'\t' read -r id digest <<< "${identity%$'\r'}"
"$(dirname "$0")/download-verified-artifact.sh" "$GITHUB_REPOSITORY" "$id" "$digest" "$output"
