#!/usr/bin/env bash
# Print one hash over everything the image is built from (rust/ and
# candidate/). full-gate.sh records it in gate/passed.json for the tree it
# tested; CI compares it before it publishes a release tag.
#
# Usage: scripts/gate-tree.sh [COMMIT]   (default: the working tree)
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -gt 0 ]]; then
  tree="$1^{tree}"
else
  # A scratch index: the caller's staged changes stay as they are.
  index="$(mktemp -d)"
  trap 'rm -rf "$index"' EXIT
  export GIT_INDEX_FILE="$index/index"
  git read-tree HEAD
  git add -A -- rust candidate
  tree="$(git write-tree)"
fi
git ls-tree "$tree" rust candidate | git hash-object --stdin
