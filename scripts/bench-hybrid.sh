#!/usr/bin/env bash
# Hybrid canary benchmark (R6): the stock 2026.2.7 image (Django behind its
# front server) against the hybrid image with a release build of rust/, on
# the same fixture, one stack under load at a time.
#
# Usage: scripts/bench-hybrid.sh [report-dir]   (VUS, SECONDS tune k6)
# Takes the host's Docker lock (~/.cache/ak-docker-lock) for the whole run.
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:-rust/target/bench/$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$out"
out="$(realpath "$out")"
lock="$HOME/.cache/ak-docker-lock"
mkdir -p "$HOME/.cache"
until mkdir "$lock" 2>/dev/null; do sleep 30; done
echo bench-hybrid > "$lock/owner"
cleanup() {
  local ids
  ids="$(docker ps -aq --filter label=com.docker.compose.project=ak-api)"
  if [[ -n "$ids" ]]; then docker rm -f $ids >/dev/null; fi
  rm -rf "$lock"
}
trap cleanup EXIT

toolchain=authentik-rs-toolchain:2026.2.7
echo "[bench] release build"
docker run --rm -v "$PWD/rust:/build" -v ak-rs-cargo-registry:/root/.cargo/registry \
  -v ak-rs-target:/target -e CARGO_TARGET_DIR=/target -w /build --entrypoint cargo "$toolchain" \
  build --package authentik --no-default-features --features core --locked --release 2>&1 | tail -1
mkdir -p rust/.cand
docker run --rm -v ak-rs-target:/target -v "$PWD/rust/.cand:/out" --entrypoint sh "$toolchain" \
  -c 'cp /target/release/authentik /out/authentik-release.new && mv -f /out/authentik-release.new /out/authentik-release'

echo "[bench] stacks"
(cd reference && docker compose --env-file .env up -d --wait postgresql >/dev/null)
API_SUITES=none CAND_BINARY="$PWD/rust/.cand/authentik-release" \
  CANDIDATE_IMAGE=authentik-rs-candidate:2026.2.7 \
  API_SCHEMA_GUARD="$PWD/rust/target/debug/ak-schema-guard" \
  tests/api/run.sh --keep > "$out/stacks.log" 2>&1
# ref2 only exists for the differential; it would compete for the CPU.
docker stop ak-api-ref2-1 ak-api-ref2-db-1 >/dev/null

for stack in ref:29000:cand cand:29100:ref; do
  IFS=: read -r name port other <<<"$stack"
  # Only the stack under load runs its server.
  docker stop "ak-api-$other-1" >/dev/null
  docker start "ak-api-$name-1" >/dev/null
  until curl -sf -o /dev/null -H 'Host: authentik.test' "http://127.0.0.1:$port/-/health/ready/"; do sleep 2; done
  for _ in 1 2 3; do
    curl -s -o /dev/null -H 'Host: authentik.test' -H 'Authorization: Bearer m7-akadmin' \
      "http://127.0.0.1:$port/api/v3/core/applications/" || true
  done
  echo "[bench] $name"
  ( while :; do
      docker stats --no-stream --format '{{.MemUsage}}' "ak-api-$name-1" 2>/dev/null | cut -d' ' -f1
      sleep 5
    done ) > "$out/$name.memtrace" &
  sampler=$!
  k6 run --quiet -e BASE="http://127.0.0.1:$port" -e TOKEN=m7-akadmin \
    --summary-export "$out/$name.json" tests/bench/hybrid.js > "$out/$name.k6.log" 2>&1 || true
  kill "$sampler" 2>/dev/null
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' "ak-api-$name-1" > "$out/$name.mem"
  docker exec "ak-api-$name-1" sh -c 'du -sh /dev/shm 2>/dev/null; ps -eo rss,args --sort=-rss | head -6' \
    > "$out/$name.procs" 2>&1 || true
done

python3 -I - "$out" <<'EOF'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
data = {s: json.loads((out / f"{s}.json").read_text())["metrics"] for s in ("ref", "cand")}
mem = {s: (out / f"{s}.mem").read_text().split(" ", 1)[1].strip() for s in ("ref", "cand")}
peak = {s: max((out / f"{s}.memtrace").read_text().split(), default="?",
               key=lambda v: float(v.rstrip("GMKiB") or 0) * (1024 if v.endswith("GiB") else 1)) for s in ("ref", "cand")}
names = sorted({k.split("endpoint:")[1].rstrip("}") for k in data["ref"] if "endpoint:" in k})
rows = ["| endpoint | Django p50 / p95 ms | hybrid p50 / p95 ms | Django req/s | hybrid req/s | hybrid OK rate |",
        "| --- | --- | --- | --- | --- | --- |"]
def get(stack, metric, name):
    return data[stack].get(f"{metric}{{endpoint:{name}}}", {})
for name in names:
    d = {s: get(s, "http_req_duration", name) for s in data}
    r = {s: get(s, "http_reqs", name) for s in data}
    ok = get("cand", "checks", name).get("value")
    rows.append(f"| {name} | {d['ref'].get('med', 0):.1f} / {d['ref'].get('p(95)', 0):.1f} "
                f"| {d['cand'].get('med', 0):.1f} / {d['cand'].get('p(95)', 0):.1f} "
                f"| {r['ref'].get('rate', 0):.0f} | {r['cand'].get('rate', 0):.0f} | {ok} |")
rows.append("")
rows.append(f"Server container memory after the run: Django {mem['ref']}, hybrid {mem['cand']}; "
            f"peak while loaded: Django {peak['ref']}, hybrid {peak['cand']}.")
(out / "summary.md").write_text("\n".join(rows) + "\n")
print("\n".join(rows))
EOF
