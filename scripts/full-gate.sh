#!/usr/bin/env bash
# The full differential gate, in the groups tests/api/run.sh allows (the
# executor and worker suites need stacks fresh from the snapshot). Takes the
# host's Docker lock (~/.cache/ak-docker-lock) for the whole run.
#
# Usage: scripts/full-gate.sh REPORT_DIR
# Needs rust/.cand/authentik (the candidate binary) and the host-built
# rust/target/debug/ak-schema-guard. Exits non-zero if any group fails.
set -uo pipefail
cd "$(dirname "$0")/.."
out="${1:?usage: full-gate.sh REPORT_DIR}"
mkdir -p "$out"
out="$(realpath "$out")"
lock="$HOME/.cache/ak-docker-lock"
mkdir -p "$HOME/.cache"
until mkdir "$lock" 2>/dev/null; do sleep 30; done
echo full-gate > "$lock/owner"
cleanup() {
  local ids
  ids="$(docker ps -aq --filter label=com.docker.compose.project="${API_PROJECT:-ak-api}")"
  if [[ -n "$ids" ]]; then docker rm -f $ids >/dev/null; fi
}
trap 'cleanup; rm -rf "$lock"' EXIT
(cd reference && docker compose --env-file .env up -d --wait postgresql >/dev/null)

export CAND_BINARY="${CAND_BINARY:-$PWD/rust/.cand/authentik}"
export CANDIDATE_IMAGE="${CANDIDATE_IMAGE:-authentik-rs-candidate:2026.2.7}"
export API_SCHEMA_GUARD="${API_SCHEMA_GUARD:-$PWD/rust/target/debug/ak-schema-guard}"
export API_JOBS="${API_JOBS:-6}"
status=0
group() {
  local name="$1"
  shift
  mkdir -p "$out/$name"
  if env API_REPORT_DIR="$out/$name" "$@" tests/api/run.sh > "$out/$name/run.log" 2>&1; then
    echo "[gate] $name PASS"
  else
    echo "[gate] $name FAIL ($out/$name/run.log)"
    status=1
  fi
  cleanup
}
group api API_SUITES="reads writes"
group flows API_SUITES="executor invalidation authorize" EXECUTOR_REQUIRE_RUST=1 \
  INVALIDATION_REQUIRE_RUST=1 AUTHORIZE_REQUIRE_RUST=1
group identification API_SUITES=executor EXECUTOR_IDENTIFICATION=1
group worker API_SUITES=worker WORKER_REQUIRE_RUST=1
exit $status
