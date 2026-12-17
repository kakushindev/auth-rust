"""Exercise the first and continuing identification GET on fixture stacks."""

import argparse
import base64
import http.client
import json
import os
import runpy
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from http.cookies import SimpleCookie
from pathlib import Path
from threading import Barrier
from urllib.parse import urlencode


PLAN = "authentik/flows/plan"
GET = "authentik/flows/get"
HISTORY = "authentik/flows/history"
COOKIE = "authentik_session"
USER_AGENT = "authentik-executor-fixture"
HEADERS = {"Host": "authentik.test", "User-Agent": USER_AGENT, "X-Forwarded-For": "192.0.2.9"}
STACKS = {"ref": "API_REF_HTTP", "ref2": "API_REF2_HTTP", "cand": "API_CAND_HTTP"}
NORMALIZER = Path(__file__).with_name("normalize.py").read_text()
SELF_TEST = Path(__file__).with_name("self_test.py").read_text()
RESUME_SENTINEL = "executor_fixture_resumed"


def probe(stack, action, session_id=None):
    # The Compose stacks here are created by tests/api/run.sh from one fixture dump.
    container = f"{os.environ['API_PROJECT']}-{stack}-1"
    if action == "self-test":
        program = (
            "import json, sys, types\n"
            "module = types.ModuleType('normalize')\n"
            "sys.modules['normalize'] = module\n"
            f"exec({NORMALIZER!r}, module.__dict__)\n"
            f"exec({SELF_TEST!r})\n"
            "print('[executor-probe] ' + json.dumps({'seeded_differences': run_self_test()}))"
        )
    else:
        program = NORMALIZER + f"\nprobe({action!r})"
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c", program],
        input=json.dumps(session_id), capture_output=True, text=True, timeout=60, check=False,
    )
    lines = [line.removeprefix("[executor-probe] ") for line in result.stdout.splitlines()
             if line.startswith("[executor-probe] ")]
    if result.returncode or len(lines) != 1:
        errors = result.stderr.strip().splitlines()
        hint = errors[-1].split(":", 1)[0] if errors else "missing probe output"
        raise RuntimeError(f"{stack} executor {action} failed ({hint})")
    return json.loads(lines[0])


def request_challenge(port, destination, session_cookie=None, *, submission=None,
                      flow_slug="default-authentication-flow", extra_headers=None, cookies=None):
    path = f"/api/v3/flows/executor/{flow_slug}/?" + urlencode({
        "query": urlencode({"next": destination}),
    })
    headers = {**HEADERS, **(extra_headers or {})}
    # `cookies` is the browser's jar for everything but the session.
    jar = dict(cookies or {})
    if session_cookie is not None:
        jar[COOKIE] = session_cookie
    if jar:
        headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in jar.items())
    payload = None
    if submission is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(submission)
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("GET" if payload is None else "POST", path, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        body = json.loads(raw) if response.status == 200 else None
        if isinstance(body, dict) and body.get("component") == "ak-stage-flow-error":
            request_id = body.pop("request_id", None)
            assert request_id and request_id == response.getheader("X-Authentik-Id"), (
                "executor did not tie the error challenge to the HTTP request"
            )
        received = SimpleCookie()
        for header in response.headers.get_all("Set-Cookie", []):
            received.load(header)
        if cookies is not None:
            cookies.update({name: item.value for name, item in received.items() if name != COOKIE})
        morsel = received.get(COOKIE)
        cookie = morsel.value if morsel is not None else session_cookie
        return {
            "status": response.status,
            "rust": response.headers.get("X-Authentik-Rs"),
            "body": body,
            "location": response.headers.get("Location"),
            "content_type": response.headers.get("Content-Type"),
            "allow": response.headers.get("Allow"),
            "content_language": response.headers.get("Content-Language"),
            "frame_options": response.headers.get("X-Frame-Options"),
            "cookie_attributes": {key: value for key, value in morsel.items() if key != "expires"}
            if morsel is not None else None,
            # Every cookie the response sets, in order, without values or dates.
            "set_cookies": [
                (name, {key: value for key, value in item.items() if key != "expires"})
                for name, item in received.items()
            ],
        }, cookie
    finally:
        connection.close()


def session_key(cookie):
    if not cookie:
        raise ValueError("executor response did not establish a session")
    payload = cookie.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sid"]


def check_state(state, flow_id, destination, *, seeded):
    session = state["session"]
    plan = session[PLAN]
    assert plan["flow_pk"] == flow_id and plan["entries"], "session plan has wrong flow or no bindings"
    assert plan["entries"][0]["stage"]["class"] == "authentik_stages_identification.IdentificationStage"
    assert state["cache"] is not None, "executor did not populate the planner cache"
    expected = deepcopy(state["cache"])
    if seeded:
        expected["context"]["values"][RESUME_SENTINEL] = True
    assert expected == plan, "session plan differs from planner cache or lost the fixture-only resume context"
    assert state["stage_cache_independent"], "clearing lazy stage caches changed the plan"
    assert not state["authenticated"], "identification GET unexpectedly authenticated the session"
    assert session[HISTORY] == [], "identification GET unexpectedly advanced flow history"
    assert session[GET]["values"] == [["next", [destination]]], "executor lost the wrapped query"
    assert state["expires_in_future"] and state["client_ip"] and state["user_agent"] == USER_AGENT


def exercise(stack, port):
    prepared = probe(stack, "prepare")
    assert prepared["cache_empty"], f"{stack} executor started with cached planner state"
    steps = []
    cookie = None
    initial_key = None
    initial_cache = None
    for index, destination in enumerate(("/", "/if/user/", "/if/admin/", "/")):
        if index == 3:
            cookie = None  # A different anonymous browser, with a warm planner cache.
        response, cookie = request_challenge(port, destination, cookie)
        assert response["status"] == 200, f"{stack} executor returned HTTP {response['status']}"
        body = response["body"]
        assert isinstance(body, dict) and body.get("component") == "ak-stage-identification", (
            f"{stack} unexpected identification challenge"
        )
        key = session_key(cookie)
        state = probe(stack, "inspect", key)
        check_state(state, prepared["flow_pk"], destination, seeded=index == 2)
        if initial_key is None:
            assert response["cookie_attributes"] is not None, f"{stack} initial GET omitted session cookie"
            initial_key = key
            initial_cache = state["cache"]
        elif index == 3:
            assert key != initial_key, f"{stack} warm-cache request reused another browser's session"
            assert state["cache"] == initial_cache, f"{stack} warm-cache request replaced the planner cache"
        else:
            assert key == initial_key, f"{stack} replaced session during same-flow resume"
            assert state["cache"] == initial_cache, f"{stack} replaced the planner cache during resume"
        steps.append({"response": response, "state": state})
        if index == 1:
            assert probe(stack, "seed-resume", key)["seeded"]
    return steps


def comparable(step):
    response = {key: value for key, value in step["response"].items() if key != "rust"}
    return {"response": json.dumps(response, sort_keys=True), "state": json.dumps(step["state"], sort_keys=True)}


def changed_paths(reference, candidate, prefix):
    if isinstance(reference, dict) and isinstance(candidate, dict):
        paths = []
        for key in sorted(reference.keys() | candidate.keys()):
            path = f"{prefix}.{key}"
            if key in reference and key in candidate:
                paths.extend(changed_paths(reference[key], candidate[key], path))
            else:
                paths.append(path)
        return paths
    return [] if json.dumps(reference) == json.dumps(candidate) else [prefix]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--require-rust", action="store_true", help="require Rust first GET and Django fallbacks")
    modes.add_argument("--throttle-only", action="store_true", help="exercise the exhausted anonymous throttle")
    modes.add_argument("--identification-submit", action="store_true", help="exercise the transition to password")
    modes.add_argument("--identification-require-rust", action="store_true",
                       help="require Rust identification GET and POST and Django password GET")
    modes.add_argument("--concurrent", action="store_true", help="require the native route on concurrent cold GETs")
    modes.add_argument("--invalidation", action="store_true", help="exercise local logout in the default invalidation flow")
    modes.add_argument("--invalidation-require-rust", action="store_true",
                       help="require Rust to serve local logout in the default invalidation flow")
    modes.add_argument("--authorize", action="store_true",
                       help="exercise the silent OAuth2 authorize of a logged-in session")
    modes.add_argument("--authorize-require-rust", action="store_true",
                       help="require Rust to serve the warm-cache silent OAuth2 authorizes")
    options = parser.parse_args()
    report = {"outcome": "FAILED", "require_rust": options.require_rust, "cases": []}
    try:
        if options.throttle_only:
            compare_throttled_stacks(report)
        elif options.identification_submit or options.identification_require_rust:
            check = runpy.run_path(str(Path(__file__).with_name("identification_submit.py")))
            sso = runpy.run_path(str(Path(__file__).with_name("sso_login.py")))
            # Run all cases by default. EXECUTOR_ONLY can isolate MFA
            # scenarios without repeating identification and SSO.
            only = os.environ.get("EXECUTOR_ONLY")
            require_rust = options.identification_require_rust
            mfa = runpy.run_path(str(Path(__file__).with_name("mfa_login.py")))
            failure = runpy.run_path(str(Path(__file__).with_name("mfa_failure.py")))
            logins = started = mfa_success = mfa_retry = passkeys = True
            if only not in ("mfa", "mfa-failure", "webauthn", "mfa-all"):
                logins = check["compare_identification_submit"](
                    report, probe, request_challenge, session_key, require_rust=require_rust,
                )
                started = sso["compare_sso_login"](report, STACKS, session_key, require_rust=require_rust)
            if only not in ("mfa-failure", "webauthn"):
                mfa_success = mfa["compare_mfa_login"](
                    report, STACKS, sso["send"], session_key, require_rust=require_rust,
                )
            if only not in ("mfa", "webauthn"):
                mfa_retry = failure["compare_wrong_code"](
                    report, STACKS, sso["send"], session_key, mfa, require_rust=require_rust,
                )
            if only not in ("mfa", "mfa-failure"):
                webauthn = runpy.run_path(str(Path(__file__).with_name("mfa_webauthn.py")))
                passkeys = webauthn["compare_webauthn"](
                    report, STACKS, sso["send"], session_key, require_rust=require_rust,
                )
            if logins and started and mfa_success and mfa_retry and passkeys:
                report["outcome"] = "PASS"
        elif options.concurrent:
            if compare_concurrent(report, require_rust=True):
                report["outcome"] = "PASS"
        elif options.invalidation or options.invalidation_require_rust:
            check = runpy.run_path(str(Path(__file__).with_name("invalidation.py")))
            if check["compare_invalidation"](
                report, STACKS, request_challenge, session_key, comparable,
                require_rust=options.invalidation_require_rust,
            ):
                report["outcome"] = "PASS"
        elif options.authorize or options.authorize_require_rust:
            check = runpy.run_path(str(Path(__file__).with_name("authorize.py")))
            if check["compare_authorize"](
                report, STACKS, session_key, require_rust=options.authorize_require_rust,
            ):
                report["outcome"] = "PASS"
        else:
            compare_stacks(report, options.require_rust)
    except (AssertionError, RuntimeError, subprocess.TimeoutExpired, ValueError,
            KeyError, IndexError, OSError, http.client.HTTPException) as error:
        report["failure"] = {"type": type(error).__name__, "message": str(error)}
    temporary_report = options.report.with_suffix(".tmp")
    temporary_report.write_text(json.dumps(report, indent=2) + "\n")
    temporary_report.replace(options.report)
    print("[executor] " + json.dumps(report))
    return 0 if report["outcome"] == "PASS" else 1


def compare_stacks(report, require_rust):
    report["self_test"] = probe("ref", "self-test")
    assert report["self_test"]["seeded_differences"] > 0, "executor oracle self-test had no perturbations"
    runs = {name: exercise(name, int(os.environ[port])) for name, port in STACKS.items()}
    results = report["cases"]
    for index, case in enumerate((
        "anonymous initial identification GET",
        "same-flow resume from untouched session",
        "same-flow resume preserves session-only context",
        "fresh anonymous GET with warm planner cache",
    )):
        ref, ref2, cand = (runs[name][index] for name in STACKS)
        reference = comparable(ref)
        candidate = comparable(cand)
        result = {
            "case": case,
            "references_equal": reference == comparable(ref2),
            "candidate_equal": reference == candidate,
            "candidate_rust_route": cand["response"]["rust"],
            "binding_count": len(cand["state"]["session"][PLAN]["entries"]),
            "differences": [path for field in reference if reference[field] != candidate[field]
                            for path in changed_paths(json.loads(reference[field]), json.loads(candidate[field]), field)],
        }
        results.append(result)
    valid = all(row["references_equal"] and row["candidate_equal"] for row in results)
    if require_rust:
        # A reload of an untouched session is native (`resumed_get`); one the
        # fixture seeded with a session-only key is Django's.
        valid &= [row["candidate_rust_route"] for row in results] == [
            "flow_executor", "flow_executor", None, "flow_executor"]
        valid &= survives_stalled_backend(report)
    concurrent_valid = compare_concurrent(report, require_rust)
    report["outcome"] = "PASS" if valid and concurrent_valid else "FAILED"


def survives_stalled_backend(report):
    """Freeze the candidate's gunicorn past the throttle probe's deadline: the
    visitor waits for Django and still gets the login page, never a 503."""
    container = f"{os.environ['API_PROJECT']}-cand-1"

    def signal(name):
        # The bracket keeps the shell's own command line out of the match.
        script = ("for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline 2>/dev/null | grep -q '[g]unicorn' "
                  f"&& kill -{name} $(basename $p); done; true")
        subprocess.run(["docker", "exec", "-u", "0", container, "sh", "-c", script], check=True, timeout=30)

    signal("STOP")
    try:
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(request_challenge, int(os.environ[STACKS["cand"]]), "/")
            time.sleep(1.5)
            waiting = not pending.done()
            signal("CONT")
            response, _ = pending.result(timeout=60)
    finally:
        signal("CONT")
    report["cases"].append({"case": "identification GET while Django is stalled", "status": response["status"],
                            "waited_for_django": waiting, "candidate_rust_route": response["rust"]})
    return waiting and response["status"] == 200 and response["rust"] is None


def compare_concurrent(report, require_rust):
    stacks = {}
    routes = {}
    for stack, port_var in STACKS.items():
        prepared = probe(stack, "prepare")
        assert prepared["cache_empty"], f"{stack} concurrent executor started with cached planner state"
        start = Barrier(2, timeout=10)
        port = int(os.environ[port_var])

        def cold_get():
            start.wait()
            return request_challenge(port, "/")

        with ThreadPoolExecutor(max_workers=2) as workers:
            pending = [workers.submit(cold_get) for _ in range(2)]
            pair = [future.result() for future in pending]

        statuses = [response["status"] for response, _ in pair]
        assert statuses == [200, 200], f"{stack} simultaneous executor GETs returned {statuses}"
        keys = [session_key(cookie) for _, cookie in pair]
        assert len(set(keys)) == 2, f"{stack} simultaneous browsers received the same session"
        steps = []
        for (response, _), key in zip(pair, keys, strict=True):
            state = probe(stack, "inspect", key)
            check_state(state, prepared["flow_pk"], "/", seeded=False)
            assert response["body"].get("component") == "ak-stage-identification"
            steps.append(comparable({"response": response, "state": state}))
        stacks[stack] = steps
        routes[stack] = [response["rust"] for response, _ in pair]

    expected = stacks["ref"][0]
    references_equal = all(step == expected for name in ("ref", "ref2") for step in stacks[name])
    candidate_equal = all(step == expected for step in stacks["cand"])
    candidate_routes = routes["cand"]
    report["cases"].append({"case": "two concurrent cold identification GETs",
                            "references_equal": references_equal, "candidate_equal": candidate_equal,
                            "candidate_rust_routes": candidate_routes})
    return references_equal and candidate_equal and (
        # The loser of a cold start finds a busy planner (Django serves it) or
        # the warm cache (Rust does).
        not require_rust or "flow_executor" in candidate_routes
    )


def compare_throttled_stacks(report):
    results = {}
    for stack, name in STACKS.items():
        port = int(os.environ[name])
        assert probe(stack, "prepare")["cache_empty"]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            # This reaches Django on all three stacks and consumes the lone
            # request in the fixture worker's anonymous throttle bucket.
            for expected in (200, 429):
                connection.request("OPTIONS", "/api/v3/root/config/", headers=HEADERS)
                response = connection.getresponse()
                response.read()
                assert response.status == expected, f"{stack} unexpected throttle control HTTP {response.status}"
        finally:
            connection.close()
        response, cookie = request_challenge(port, "/")
        state = probe(stack, "inspect", session_key(cookie)) if cookie else None
        results[stack] = {"response": response, "state": state}

    statuses = {stack: step["response"]["status"] for stack, step in results.items()}
    errors = all(step["response"]["body"] == {"component": "ak-stage-flow-error"} for step in results.values())
    equivalent = comparable(results["ref"]) == comparable(results["ref2"]) == comparable(results["cand"])
    route = results["cand"]["response"]["rust"]
    report["cases"].append({"case": "executor with exhausted anonymous throttle", "statuses": statuses,
                            "flow_error_challenge": errors, "equal": equivalent, "candidate_rust_route": route})
    report["outcome"] = "PASS" if set(statuses.values()) == {200} and errors and equivalent and route is None else "FAILED"


if __name__ == "__main__":
    raise SystemExit(main())
