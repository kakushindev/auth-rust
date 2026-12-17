#!/usr/bin/env bash
# The full differential gate, in the groups tests/api/run.sh allows (the
# executor and worker suites need stacks fresh from the snapshot). Takes the
# host's Docker lock (~/.cache/ak-docker-lock) for the whole run.
#
# Usage: scripts/full-gate.sh REPORT_DIR
# Builds the candidate binary from the working tree and needs the host-built
# rust/target/debug/ak-schema-guard. Exits non-zero if any group fails. When
# all pass it writes gate/passed.json: commit it with the tested code, because
# CI refuses a release tag whose rust/ and candidate/ differ from it.
# With CAND_BINARY set, that binary is tested and nothing is recorded.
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

# The binary is mounted over the stock image's /bin/authentik.
export CANDIDATE_IMAGE="${CANDIDATE_IMAGE:-ghcr.io/goauthentik/server:2026.2.7}"
tree=""
if [[ -z "${CAND_BINARY:-}" ]]; then
  toolchain="${TOOLCHAIN_IMAGE:-authentik-rs-toolchain:2026.2.7}"
  tree="$(scripts/gate-tree.sh)"
  docker run --rm -v "$PWD/rust:/build" -v ak-rs-cargo-registry:/root/.cargo/registry \
    -v ak-rs-target:/target -v "$out:/out" -e CARGO_TARGET_DIR=/target -w /build \
    --entrypoint sh "$toolchain" -c 'cargo build --package authentik --no-default-features \
      --features core --locked && cp /target/debug/authentik /out/authentik' \
    > "$out/build.log" 2>&1 || { echo "[gate] build FAIL ($out/build.log)"; exit 1; }
  export CAND_BINARY="$out/authentik"
fi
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
# One group per tests/suites.d/NN-<name>.env, in name order.
for file in tests/suites.d/*.env; do
  name="$(basename "$file" .env)"
  name="${name#*-}"
  settings=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] || settings+=("$line")
  done < "$file"
  group "$name" "${settings[@]}"
done
if [[ $status == 0 && -n "$tree" ]]; then
  if [[ "$(scripts/gate-tree.sh)" != "$tree" ]]; then
    echo "[gate] PASS, but rust/ or candidate/ changed meanwhile: not recorded"
    exit 1
  fi
  mkdir -p gate
  python3 -I - "$tree" "$out" > gate/passed.json <<'PY'
import datetime, json, pathlib, sys

tree, out = sys.argv[1], pathlib.Path(sys.argv[2])
suites = {}
for log in sorted(out.glob("*/run.log")):
    for line in log.read_text(errors="replace").splitlines():
        if line.startswith('{"cases"'):
            summary = json.loads(line)
            name = "reads" if "reference_status_histogram" in summary else "writes"
            suites[name] = {"cases": summary["cases"], **summary["buckets"]}
print(json.dumps({
    "tree": tree,
    "passed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    "groups": sorted(log.parent.name for log in out.glob("*/run.log")),
    "suites": suites,
}, indent=2))
PY
  echo "[gate] recorded $tree in gate/passed.json"
fi
exit $status
