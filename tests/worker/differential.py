"""P5 worker differential: the ported actors on the Rust worker against Python.

Run by tests/api/run.sh (suite `worker`) on its three stacks, which run
servers only. The compose project gets tests/worker/compose.yml, whose
worker services this script starts by name:

A. prepare.py (removes the brands API's 500s, see there), capture.sql on
   every database, then scenario.py on every stack: the same tasks queued
   everywhere, nothing consumed yet.
B. cand-native alone (the Rust worker, `authentik native-worker`) until
   every ported task on cand is done or was declined to Python. Whatever
   is done on cand at this point, Rust did.
C. The Python workers of all three stacks (cand-native keeps running)
   until no stack has a task left to run.
D. probe.py on every stack: ref against ref2 (the noise floor) and ref
   against cand must be equal.

--require-rust (WORKER_REQUIRE_RUST=1) also fails unless the Rust worker
processed every ported actor the scenario uses and declined only for the
reasons that leave work to Python by design.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
PORTED = [
    "authentik.events.tasks.event_trigger_dispatch",
    "authentik.events.tasks.event_trigger_handler",
    "authentik.events.tasks.notification_transport",
    "authentik.events.tasks.notification_cleanup",
    "authentik.outposts.tasks.outpost_session_end",
    "authentik.providers.scim.tasks.scim_sync_direct_dispatch",
    "authentik.providers.scim.tasks.scim_sync_m2m_dispatch",
    "authentik.providers.scim.tasks.scim_sync_delete_dispatch",
]
# Declines that hand work to Python by design (see ak-worker's actors).
DESIGNED_DECLINES = {
    "policy type other than event matcher",
    "notification webhook mapping",
    "notification transport mode",
    "notification for a connected user",
    "event user pk type",
}
STACKS = ("ref", "ref2", "cand")
NATIVE = re.compile(
    r"authentik-rs worker: task (processed natively|declined to the Python worker)"
)
FIELD = r'"?{}"?\s*[=:]\s*"?([^",}}\s]+(?: [^",}}=]+)*)"?'


def compose(*args, check=True, **kwargs):
    command = [*shlex.split(os.environ["WORKER_COMPOSE"]), *args]
    return subprocess.run(command, check=check, capture_output=True, text=True, **kwargs)


def psql(stack, sql):
    result = compose("exec", "-T", f"{stack}-db", "psql", "-U", "authentik", "-d", "authentik",
                     "-v", "ON_ERROR_STOP=1", "-Atqc", sql)
    return result.stdout.strip()


def psql_file(stack, path):
    compose("exec", "-T", f"{stack}-db", "psql", "-q", "-U", "authentik", "-d", "authentik",
            "-v", "ON_ERROR_STOP=1", input=path.read_text())


def shell(stack, program, marker):
    result = compose("exec", "-T", stack, "python", "-m", "manage", "shell", "-c", program,
                     check=False, timeout=300)
    lines = [line[len(marker) + 1:] for line in result.stdout.splitlines() if line.startswith(marker)]
    if result.returncode or not lines:
        sys.stderr.write(result.stderr[-4000:])
        raise RuntimeError(f"{stack}: {marker} failed")
    return lines[-1]


def native_log():
    """(message id, outcome, reason) for every message the Rust worker took."""
    logs = compose("logs", "--no-color", "--no-log-prefix", "cand-native", check=False).stdout
    seen = []
    for line in logs.splitlines():
        match = NATIVE.search(line)
        if not match:
            continue
        message_id = re.search(FIELD.format("message_id"), line)
        reason = re.search(FIELD.format("reason"), line)
        seen.append((
            message_id.group(1) if message_id else None,
            "native" if match.group(1).startswith("processed") else "declined",
            reason.group(1) if reason else None,
        ))
    return seen


def actors_sql():
    return "ARRAY[" + ",".join(f"'{actor}'" for actor in PORTED) + "]"


def wait_rust(timeout):
    """Phase B: until every runnable ported task on cand is done or declined."""
    deadline = time.monotonic() + timeout
    stable = 0
    while time.monotonic() < deadline:
        time.sleep(2)
        pending = set(psql("cand", (
            "SELECT message_id FROM authentik_tasks_task WHERE actor_name = ANY("
            f"{actors_sql()}) AND state NOT IN ('done', 'rejected') AND (eta IS NULL OR eta <= now())"
        )).split())
        declined = {mid for mid, outcome, _ in native_log() if outcome == "declined"}
        stable = stable + 1 if pending <= declined else 0
        if stable >= 3:
            return True
    return False


def wait_quiet(timeout):
    """Phase C: until no stack has a ported task it can run now. Other
    actors (the SCIM syncs, which retry against an unreachable server) are
    not waited for."""
    deadline = time.monotonic() + timeout
    stable = 0
    busy = {}
    while time.monotonic() < deadline:
        time.sleep(3)
        busy = {
            stack: psql(stack, (
                "SELECT string_agg(actor_name || ' ' || state, ', ') FROM authentik_tasks_task "
                f"WHERE actor_name = ANY({actors_sql()}) AND state NOT IN ('done', 'rejected') "
                "AND (eta IS NULL OR eta <= now())"
            ))
            for stack in STACKS
        }
        stable = stable + 1 if not any(busy.values()) else 0
        if stable >= 3:
            return {}
    return busy


def diff(name, a, b, limit=20):
    """Differences between two probe sections, as printable lines."""
    if a == b:
        return []
    if isinstance(a, list) and isinstance(b, list):
        dump = lambda rows: [json.dumps(row, sort_keys=True, ensure_ascii=False) for row in rows]  # noqa: E731
        left, right = dump(a), dump(b)
        only_a = [row for row in left if row not in right or left.count(row) > right.count(row)]
        only_b = [row for row in right if row not in left or right.count(row) > left.count(row)]
        return ([f"  {name} only in first: {row[:600]}" for row in dict.fromkeys(only_a)][:limit]
                + [f"  {name} only in second: {row[:600]}" for row in dict.fromkeys(only_b)][:limit])
    return [f"  {name}: {json.dumps(a, sort_keys=True)[:800]} != {json.dumps(b, sort_keys=True)[:800]}"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True)
    parser.add_argument("--require-rust", action="store_true")
    args = parser.parse_args()
    report = {"phases": {}}
    since = time.time() - 1

    # A. Capture, then the same scenario on every stack.
    for stack in STACKS:
        shell(stack, (HERE / "prepare.py").read_text(), "[worker-prepare]")
        psql_file(stack, HERE / "capture.sql")
        shell(stack, (HERE / "scenario.py").read_text(), "[worker-scenario]")
    queued = {stack: int(psql(stack, (
        f"SELECT count(*) FROM authentik_tasks_task WHERE actor_name = ANY({actors_sql()}) "
        "AND state = 'queued'"
    ))) for stack in STACKS}
    print(f"[worker] scenario queued ported tasks: {queued}")
    report["phases"]["queued"] = queued

    # B. The Rust worker alone on cand.
    compose("--profile", "worker", "up", "-d", "--no-deps", "cand-native")
    rust_settled = wait_rust(1200)
    done_by_rust = psql("cand", (
        "SELECT actor_name || ' ' || message_id FROM authentik_tasks_task WHERE actor_name = ANY("
        f"{actors_sql()}) AND state = 'done' AND message_id IN (SELECT message_id FROM p5_task_message)"
    )).splitlines()
    log = native_log()
    native_ids = {mid for mid, outcome, _ in log if outcome == "native"}
    declines = {}
    for _, outcome, reason in log:
        if outcome == "declined":
            declines[reason] = declines.get(reason, 0) + 1
    per_actor = {}
    unexplained = []
    for line in done_by_rust:
        actor, message_id = line.split(" ", 1)
        per_actor[actor] = per_actor.get(actor, 0) + 1
        if message_id not in native_ids:
            unexplained.append(message_id)
    print(f"[worker] rust phase settled={rust_settled} done={per_actor} declined={declines}")
    report["phases"]["rust"] = {"settled": rust_settled, "done": per_actor, "declined": declines,
                                "done_without_native_log": unexplained}

    # C. The Python workers.
    compose("--profile", "worker", "up", "-d", "--no-deps", "ref-worker", "ref2-worker", "cand-worker")
    busy = wait_quiet(1800)
    if busy:
        print(f"[worker] still busy after the wait: {busy}")
    report["phases"]["python"] = {"busy": busy}
    compose("--profile", "worker", "stop", "ref-worker", "ref2-worker", "cand-worker", "cand-native")
    native_after = len([1 for _, outcome, _ in native_log() if outcome == "native"])

    # D. Compare.
    probe = f"SINCE = {since!r}\n" + (HERE / "probe.py").read_text()
    states = {stack: json.loads(shell(stack, probe, "[worker-probe]")) for stack in STACKS}
    for stack in STACKS:
        psql_file(stack, HERE / "uncapture.sql")
    compose("--profile", "worker", "rm", "-f", "ref-worker", "ref2-worker", "cand-worker", "cand-native")

    sections = ("tasks", "notifications", "cache", "channel_messages", "events")
    failures = []
    summary = {}
    for left, right in (("ref", "ref2"), ("ref", "cand")):
        lines = []
        for section in sections:
            lines += diff(section, states[left][section], states[right][section])
        equal = not lines
        summary[f"{left}-{right}"] = equal
        print(f"[worker] {left} vs {right}: {'equal' if equal else 'DIFFERENT'}")
        for line in lines[:80]:
            print(line)
        if not equal:
            failures.append(f"{left} vs {right}")
    counts = {section: len(states["ref"][section]) for section in sections}
    print(f"[worker] compared: {counts}")
    report |= {"equal": summary, "counts": counts, "native_processed": native_after}

    if args.require_rust:
        used = {task["actor"] for task in states["cand"]["tasks"]} & set(PORTED)
        missing = sorted(actor for actor in used if actor not in per_actor)
        unexpected = sorted(reason for reason in declines if reason not in DESIGNED_DECLINES)
        ok = rust_settled and not missing and not unexpected and not unexplained and native_after > 0
        print(f"[worker] require-rust: {'PASS' if ok else 'FAIL'} missing={missing} "
              f"unexpected_declines={unexpected} done_without_native_log={len(unexplained)}")
        report["require_rust"] = {"pass": ok, "missing": missing, "unexpected_declines": unexpected}
        if not ok:
            failures.append("require-rust")
    Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if failures:
        print(f"[worker] FAILED: {', '.join(failures)}")
        return 1
    print("[worker] ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
