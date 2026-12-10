"""Characterize identification submission and the first password GET on API fixtures."""

import inspect
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlencode


FIXTURE_USER = {"username": "m8-sess-plain", "path": "users/m8", "is_active": True}
FLOW_SLUG = "default-authentication-flow"
DESTINATION = "/"
FLOW_URL = f"/api/v3/flows/executor/{FLOW_SLUG}/?" + urlencode({"query": urlencode({"next": DESTINATION})})
STACKS = {"ref": "API_REF_HTTP", "ref2": "API_REF2_HTTP", "cand": "API_CAND_HTTP"}
STEPS = ("identification GET", "identification POST", "password GET", "password POST", "validation GET", "login GET", "logout GET",
         "wrong password POST")
FIXTURE_PASSWORD = "m8-test-password"
USER_AGENT = "authentik-executor-fixture"
# One browser signs in three times. Production logins look like the second:
# a warm planner cache, the cookies of an earlier login, a public address
# with GeoIP data and an Indonesian browser.
SCENARIOS = (
    ("first login, cold planner cache", {"X-Forwarded-For": "192.0.2.9"}, None),
    ("returning browser, public address, Indonesian",
     {"X-Forwarded-For": "8.8.8.8", "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7"}, True),
    ("device cookie with a bad signature, a plan Django cached",
     {"X-Forwarded-For": "1.1.1.1", "Accept-Language": "en-US,en;q=0.9,id;q=0.8"}, False),
)
BLUEPRINT_STAGES = [
    (10, "authentik_stages_identification.IdentificationStage", "ReevaluateMarker"),
    (20, "authentik_stages_password.PasswordStage", "ReevaluateMarker"),
    (30, "authentik_stages_authenticator_validate.AuthenticatorValidateStage", "ReevaluateMarker"),
    (100, "authentik_stages_user_login.UserLoginStage", "ReevaluateMarker"),
]


def django_inspect():
    """Run inside the fixture's Django shell and project only comparison fields."""
    import json
    import sys
    from types import SimpleNamespace

    from django.contrib.auth import BACKEND_SESSION_KEY, HASH_SESSION_KEY, SESSION_KEY
    from django.db.models import Sum
    from django.http import QueryDict
    from django.utils.timezone import now

    from authentik.core.models import AuthenticatedSession, Session, User
    from authentik.core.sessions import SessionStore
    from authentik.flows.markers import ReevaluateMarker
    from authentik.flows.models import Flow
    from authentik.flows.planner import PLAN_CONTEXT_PENDING_USER, FlowPlan
    from authentik.flows.views.executor import SESSION_KEY_GET, SESSION_KEY_HISTORY, SESSION_KEY_PLAN
    from authentik.lib.avatars import avatar_mode_generated
    from authentik.policies.reputation.models import Reputation
    from authentik.stages.password.stage import PLAN_CONTEXT_INITIAL_SCORE

    session_id, slug, expected_user, destination = json.load(sys.stdin)
    flow_id = Flow.objects.values_list("pk", flat=True).get(slug=slug).hex
    fixture_pk = User.objects.values_list("pk", flat=True).get(**expected_user)
    auth_keys = {SESSION_KEY, BACKEND_SESSION_KEY, HASH_SESSION_KEY, "authenticatedsession"}
    # session_id comes from the fresh browser against the Compose fixture verified by the caller.
    data = Session.objects.filter(expires__gt=now()).values_list("session_data", flat=True).get(session_key=session_id)
    session = SessionStore().decode(data)

    def summarize_plan(plan):
        if type(plan) is not FlowPlan or plan.flow_pk != flow_id:
            raise ValueError("unexpected fixture flow plan")
        entries = []
        for binding, marker in zip(plan.bindings, plan.markers, strict=True):
            entries.append({
                "binding": binding.pk.hex,
                "stage": binding.stage_id.hex,
                "order": binding.order,
                "stage_class": binding.stage._meta.label,
                "marker": type(marker).__name__,
                "marker_binding": marker.binding.pk.hex if type(marker) is ReevaluateMarker else None,
            })
        pending = None
        if PLAN_CONTEXT_PENDING_USER in plan.context:
            user = plan.context[PLAN_CONTEXT_PENDING_USER]
            if (type(user) is not User or user.pk != fixture_pk
                    or any(getattr(user, name) != value for name, value in expected_user.items())):
                raise ValueError("pending user does not match the synthetic fixture")
            pending = {**expected_user, "has_backend": hasattr(user, "backend")}
        summary = {
            "flow": plan.flow_pk,
            "entries": entries,
            "pending_user": pending,
            "has_auth_context": not {"user_backend", "auth_method", "auth_method_args"}.isdisjoint(plan.context),
        }
        if PLAN_CONTEXT_INITIAL_SCORE in plan.context:
            score = plan.context[PLAN_CONTEXT_INITIAL_SCORE]
            if type(score) is not int:
                raise ValueError("initial reputation score is not an integer")
            summary["initial_score"] = score
        return summary

    query = session[SESSION_KEY_GET]
    username = expected_user["username"]
    reputation_total = Reputation.objects.filter(identifier=username).aggregate(total=Sum("score"))["total"] or 0
    # The fixture's blank email and absent avatar attribute fall through to initials.
    fixture_avatar = avatar_mode_generated(SimpleNamespace(name=username, username=username), "initials")
    state = {
        "anonymous": auth_keys.isdisjoint(session) and not AuthenticatedSession.objects.filter(session_id=session_id).exists(),
        "wrapped_query_preserved": isinstance(query, QueryDict) and list(query.lists()) == [("next", [destination])],
        "plan": summarize_plan(session[SESSION_KEY_PLAN]),
        "history": [summarize_plan(plan) for plan in session[SESSION_KEY_HISTORY]],
        "reputation_total": reputation_total,
        "expected_password_avatar": fixture_avatar,
    }
    print("[identification-submit] " + json.dumps(state, allow_nan=False))


def django_inspect_login():
    """Inside the fixture's Django shell: the state `user_login` leaves."""
    import json
    import sys
    from datetime import timedelta

    from django.utils.timezone import now

    from authentik.core.models import AuthenticatedSession, Session, User
    from authentik.core.sessions import SessionStore
    from authentik.events.models import Event
    from authentik.flows.planner import FlowPlan
    from authentik.policies.reputation.models import Reputation

    old_key, new_key, username, agent = json.load(sys.stdin)
    user = User.objects.get(username=username)
    row = Session.objects.get(session_key=new_key)
    session = SessionStore().decode(row.session_data)
    history = session.pop("authentik/flows/history")
    event = session.pop("login_event")
    if type(event) is not Event or not all(type(plan) is FlowPlan for plan in history):
        raise ValueError("unexpected login session values")
    context = dict(event.context)
    request = dict(context.pop("http_request"))
    if not request.pop("request_id", None):
        raise ValueError("login event without request id")
    stored = Event.objects.get(pk=event.pk)
    state = {
        "old_session_exists": Session.objects.filter(session_key=old_key).exists(),
        "authenticated_session": AuthenticatedSession.objects.filter(session_id=new_key, user=user).exists(),
        "session_values": {key: value for key, value in session.items()},
        "session_expires_in_a_day": abs((row.expires - now()) - timedelta(days=1)) < timedelta(minutes=5),
        "session_client": [row.last_user_agent, row.expiring],
        "history": [[binding.order for binding in plan.bindings] for plan in history],
        "last_context": {
            key: (value if isinstance(value, (bool, int, str, dict, list)) else type(value).__name__)
            for key, value in history[-1].context.items() if key != "pending_user"
        },
        "pending_user_backend": getattr(history[-1].context["pending_user"], "backend", None),
        "event": {
            "action": event.action, "app": event.app, "user": event.user, "brand": event.brand,
            "client_ip": event.client_ip, "context": context, "http_request": request,
            # `expires` is set when the instance is built, `created` on save.
            "retention_days": round((event.expires - event.created).total_seconds() / 86400),
            "stored_equal": [stored.action, stored.context, stored.user] == [event.action, event.context, event.user],
        },
        "last_login_recent": user.last_login is not None and now() - user.last_login < timedelta(minutes=5),
        "reputation": list(Reputation.objects.filter(identifier=username, ip=row.last_ip).values(
            "score", "ip_geo_data", "ip_asn_data", "expiring")),
        "reputation_dates": [
            [now() - score.updated < timedelta(minutes=5),
             abs(score.expires - now() - timedelta(days=1)) < timedelta(minutes=5)]
            for score in Reputation.objects.filter(identifier=username, ip=row.last_ip)
        ],
        "login_events": Event.objects.filter(action="login", user__username=username,
                                             context__http_request__user_agent=agent).count(),
    }
    print("[login-state] " + json.dumps(state, allow_nan=False, sort_keys=True, default=str))


def inspect_login(stack, container, old_key, new_key):
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_inspect_login) + "\ndjango_inspect_login()"],
        input=json.dumps([old_key, new_key, FIXTURE_USER["username"], USER_AGENT]),
        capture_output=True, text=True, timeout=60, check=False,
    )
    lines = [line.removeprefix("[login-state] ") for line in result.stdout.splitlines()
             if line.startswith("[login-state] ")]
    if result.returncode or len(lines) != 1:
        raise RuntimeError(f"{stack} could not inspect the login session: {result.stderr[-2000:]}")
    return json.loads(lines[0])


def django_inspect_failure():
    """Inside the fixture's Django shell: what a refused password leaves."""
    import json
    import sys
    from datetime import timedelta

    from django.utils.timezone import now

    from authentik.core.models import AuthenticatedSession, Session
    from authentik.events.models import Event
    from authentik.policies.reputation.models import Reputation

    key, username, agent = json.load(sys.stdin)
    session = Session.objects.filter(session_key=key).first()
    events = Event.objects.filter(action="login_failed", context__http_request__user_agent=agent).order_by("-created")
    event = events.first()
    context = dict(event.context)
    request = dict(context.pop("http_request"))
    request_id = request.pop("request_id", None)
    scores = Reputation.objects.filter(identifier=username).order_by("ip")
    print("[failure-state] " + json.dumps({
        "session": session is not None and session.expires > now(),
        "authenticated": AuthenticatedSession.objects.filter(session_id=key).exists(),
        "events": events.count(),
        "event": {
            "app": event.app, "user": event.user, "brand": event.brand, "client_ip": event.client_ip,
            "context": context, "http_request": request, "has_request_id": bool(request_id),
            "recent": now() - event.created < timedelta(minutes=5),
            "retention_days": round((event.expires - event.created).total_seconds() / 86400),
        },
        "reputation": list(scores.values("ip", "score", "ip_geo_data", "ip_asn_data")),
        "reputation_dates": [abs(score.expires - score.updated - timedelta(days=1)) < timedelta(days=1)
                             for score in scores],
    }, allow_nan=False, sort_keys=True, default=str))


def inspect_failure(stack, container, key):
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_inspect_failure) + "\ndjango_inspect_failure()"],
        input=json.dumps([key, FIXTURE_USER["username"], USER_AGENT]),
        capture_output=True, text=True, timeout=60, check=False,
    )
    lines = [line.removeprefix("[failure-state] ") for line in result.stdout.splitlines()
             if line.startswith("[failure-state] ")]
    if result.returncode or len(lines) != 1:
        raise RuntimeError(f"{stack} could not inspect the refused password: {result.stderr[-2000:]}")
    return json.loads(lines[0])


def fixture_container(stack, port):
    container = f"{os.environ['API_PROJECT']}-{stack}-1"
    # Project only Compose metadata and the published test port, never the container environment.
    result = subprocess.run(
        ["docker", "inspect", "--type", "container", "--format",
         '{{index .Config.Labels "com.docker.compose.project.config_files"}}\n'
         '{{json (index .NetworkSettings.Ports "9000/tcp")}}', container],
        capture_output=True, text=True, timeout=10, check=False,
    )
    lines = result.stdout.splitlines()
    assert result.returncode == 0 and len(lines) == 2, f"{stack} API fixture container unavailable"
    files, bindings = lines
    assert any(Path(file).parts[-4:] == ("tests", "differential", "http", "compose.yml")
               for file in files.split(",")), f"{stack} is not an API fixture container"
    assert {"HostIp": "127.0.0.1", "HostPort": str(port)} in (json.loads(bindings) or []), (
        f"{stack} API fixture does not own the expected loopback port"
    )
    return container


def inspect_session(stack, container, session_id):
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_inspect) + "\ndjango_inspect()"],
        input=json.dumps([session_id, FLOW_SLUG, FIXTURE_USER, DESTINATION]),
        capture_output=True, text=True, timeout=60, check=False,
    )
    prefix = "[identification-submit] "
    lines = [line.removeprefix(prefix) for line in result.stdout.splitlines() if line.startswith(prefix)]
    if result.returncode or len(lines) != 1:
        raise RuntimeError(f"{stack} could not inspect the identification fixture session")
    return json.loads(lines[0])


def whoami(port, session_cookie, extra_headers):
    """`GET /api/v3/core/users/me/` with the logged-in session."""
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("GET", "/api/v3/core/users/me/", headers={
            "Host": "authentik.test", "User-Agent": USER_AGENT, "X-Forwarded-For": "192.0.2.9",
            "Accept": "application/json", "Cookie": f"authentik_session={session_cookie}", **extra_headers,
        })
        response = connection.getresponse()
        body = json.loads(response.read() or b"null")
        user = body.get("user", {}) if isinstance(body, dict) else {}
        return [response.status, user.get("username"), user.get("is_superuser")]
    finally:
        connection.close()


def warm_avatar(stack, container):
    """Resolve the fixture user's avatar once, as any earlier page would, so
    its availability check is cached on every stack alike."""
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         "from authentik.core.models import User\nfrom authentik.lib.avatars import get_avatar\n"
         f"get_avatar(User.objects.get(username={FIXTURE_USER['username']!r}))\nprint('[avatar-warm] ok')"],
        capture_output=True, text=True, timeout=120, check=False,
    )
    assert "[avatar-warm] ok" in result.stdout, f"{stack} could not warm the avatar cache"


def exercise(stack, port, probe, request_challenge, session_key):
    container = fixture_container(stack, port)
    warm_avatar(stack, container)
    assert probe(stack, "prepare")["cache_empty"], f"{stack} executor started with cached planner state"
    jar = {}
    runs = []
    for logins, (_, headers, known_device) in enumerate(SCENARIOS, start=1):
        if known_device is False:
            unsigned, _, signature = jar["authentik_device"].rpartition(".")
            # Django answers en-GB on every stack, so it caches this plan.
            assert probe(stack, "prepare")["cache_empty"]
            primed, _ = request_challenge(port, DESTINATION, extra_headers={**headers, "Accept-Language": "en-GB"})
            assert primed["rust"] is None and primed["status"] == 200, f"{stack} Django did not cache the plan"
            jar["authentik_device"] = f"{unsigned}.{'B' if signature[0] == 'A' else 'A'}{signature[1:]}"

        def request(port, destination, cookie, submission=None, *, headers=headers, **options):
            return request_challenge(port, destination, cookie, submission=submission,
                                     extra_headers=headers, cookies=jar, **options)

        steps, routes = sign_in(stack, port, container, request, session_key, headers, logins)
        context = steps[STEPS[5]]["state"]["event"]["context"]
        if known_device is not None:
            assert context["auth_method_args"] == {"known_device": known_device}, f"{stack} known device flag"
            assert context.get("asn"), f"{stack} login event has no GeoIP context"
        runs.append((steps, routes))
    return runs


def sign_in(stack, port, container, request_challenge, session_key, headers, logins):
    steps = {}
    routes = {}
    cookie = key = None
    for step, method in zip(STEPS, ("GET", "POST", "GET", "POST", "GET", "GET"), strict=False):
        submission = None
        if step == STEPS[1]:
            submission = {"component": "ak-stage-identification", "uid_field": FIXTURE_USER["username"]}
        elif step == STEPS[3]:
            submission = {"component": "ak-stage-password", "password": FIXTURE_PASSWORD}
        response, cookie = request_challenge(port, DESTINATION, cookie, submission=submission)
        routes[step] = response.pop("rust")
        expected_status = 302 if method == "POST" or step == STEPS[4] else 200
        assert response["status"] == expected_status, f"{stack} {step} returned HTTP {response['status']}"
        current_key = session_key(cookie)
        if step == STEPS[5]:
            # `login()` cycles the session key.
            assert response["body"] == {"component": "xak-flow-redirect", "to": DESTINATION, "final_redirect": True}, (
                f"{stack} login GET did not finish the flow"
            )
            assert current_key != key, f"{stack} login kept the anonymous session key"
            state = inspect_login(stack, container, key, current_key)
            assert not state["old_session_exists"] and state["authenticated_session"], f"{stack} login session rows"
            assert state["history"] == [[10, 20, 30, 100], [20, 30, 100], [30, 100], [100]], f"{stack} login history"
            assert state["last_login_recent"] and state["login_events"] == logins, f"{stack} login side effects"
            assert [name for name, _ in response["set_cookies"]] == [
                "authentik_device", "authentik_csrf", "authentik_session"], f"{stack} login cookies"
            state["me"] = whoami(port, cookie, headers)
            assert state["me"] == [200, FIXTURE_USER["username"], False], f"{stack} login session is not usable"
            steps[step] = {"response": response, "state": state}
            # The session ends in the default invalidation flow, whose plan is
            # cached from the second login on.
            response, ended = request_challenge(port, DESTINATION, cookie, flow_slug="default-invalidation-flow")
            routes[STEPS[6]] = response.pop("rust")
            assert response["status"] == 200 and not ended, f"{stack} logout kept the session cookie"
            me = whoami(port, cookie, headers)
            assert me[0] == 403, f"{stack} session works after the logout"
            steps[STEPS[6]] = {"response": response, "state": {"me": me}}
            continue
        if key is None:
            key = current_key
        assert current_key == key, f"{stack} {step} replaced the anonymous session"
        state = inspect_session(stack, container, key)
        assert state["anonymous"], f"{stack} {step} authenticated the session"
        assert state["wrapped_query_preserved"], f"{stack} {step} lost the wrapped query"
        steps[step] = {"response": response, "state": state}
        plan = state["plan"]
        if step == STEPS[4]:
            # No device: `not_configured_action = skip` calls stage_ok().
            assert response["location"] == FLOW_URL, f"{stack} validation GET did not redirect to the executor"
            assert state["history"] == [completed, password_plan, after_password], f"{stack} validation history"
            assert plan == {**after_password, "entries": after_password["entries"][1:]}, (
                f"{stack} validation GET left an unexpected plan"
            )
            steps[step] = {"response": response, "state": state}
            continue
        if step == STEPS[3]:
            # Authenticated by the inbuilt backend: the next stages remain.
            assert response["location"] == FLOW_URL, f"{stack} password POST did not redirect to the executor"
            password_plan = {**expected_password_plan, "pending_user": {**FIXTURE_USER, "has_backend": True},
                             "has_auth_context": True}
            assert state["history"] == [completed, password_plan], f"{stack} password POST history"
            after_password = {**password_plan, "entries": password_plan["entries"][1:]}
            assert plan == after_password, f"{stack} password POST left an unexpected plan"
            steps[step] = {"response": response, "state": state}
            continue
        if step == STEPS[2]:
            assert plan.get("initial_score") == state["reputation_total"], (
                f"{stack} password GET did not persist the DB aggregate as the initial reputation score"
            )
        else:
            assert "initial_score" not in plan, f"{stack} {step} stored the initial reputation score before password GET"

        if step == STEPS[0]:
            assert isinstance(response["body"], dict) and response["body"].get("component") == "ak-stage-identification", (
                f"{stack} expected the identification challenge"
            )
            initial = plan
            assert state["history"] == [] and initial["pending_user"] is None, f"{stack} started with existing flow state"
            assert not initial["has_auth_context"], f"{stack} initial plan contains authentication context"
            entries = initial["entries"]
            assert [(entry["order"], entry["stage_class"], entry["marker"]) for entry in entries] == BLUEPRINT_STAGES, (
                f"{stack} initial plan differs from the default authentication blueprint"
            )
            assert all(entry["marker_binding"] == entry["binding"] for entry in entries), (
                f"{stack} reevaluation marker references another binding"
            )
            completed = {**initial, "pending_user": {**FIXTURE_USER, "has_backend": False}}
            remaining = {**completed, "entries": entries[1:]}
        else:
            assert state["history"] == [completed], f"{stack} {step} lost the pre-pop identification history"
            if method == "POST":
                expected_plan = remaining
                assert response["location"] == FLOW_URL, f"{stack} POST did not redirect to the same executor URL"
            else:
                expected_plan = {**remaining, "initial_score": state["reputation_total"]}
                expected_password_plan = expected_plan
                expected_challenge = {
                    "component": "ak-stage-password",
                    "flow_info": steps[STEPS[0]]["response"]["body"]["flow_info"],
                    "pending_user": FIXTURE_USER["username"],
                    "pending_user_avatar": state["expected_password_avatar"],
                    "allow_show_password": False,
                }
                assert response["body"] == expected_challenge, f"{stack} unexpected password challenge for the fixture user"
                # One typo first: the challenge comes back with the error and
                # the correct password still signs in.
                refused, cookie = request_challenge(port, DESTINATION, cookie, submission={
                    "component": "ak-stage-password", "password": "not " + FIXTURE_PASSWORD})
                routes[STEPS[7]] = refused.pop("rust")
                assert refused["body"] == {**expected_challenge, "response_errors": {
                    "password": [{"string": "Invalid password", "code": "invalid"}]}}, f"{stack} refused password"
                failure = inspect_failure(stack, container, key)
                assert failure["events"] == logins and not failure["authenticated"], f"{stack} refused password state"
                failure["plan"] = inspect_session(stack, container, key)
                assert failure["plan"]["plan"] == expected_plan, f"{stack} refused password changed the plan"
                steps[STEPS[7]] = {"response": refused, "state": failure}
            assert plan == expected_plan, f"{stack} {step} has an unexpected remaining plan or pending user"
    return steps, routes


def lock_out(stack, port, request_challenge, session_key):
    """Five wrong passwords from one address: the fifth reaches
    `failed_attempts_before_cancel` and denies access."""
    container = fixture_container(stack, port)
    cookie = None
    answers = []
    headers = {"X-Forwarded-For": "9.9.9.9"}
    identification = {"component": "ak-stage-identification", "uid_field": FIXTURE_USER["username"]}
    wrong = {"component": "ak-stage-password", "password": "wrong"}
    for submission in (None, identification, None, *[wrong] * 5):
        response, cookie = request_challenge(port, DESTINATION, cookie, submission=submission, extra_headers=headers)
        route = response.pop("rust")
        if submission is wrong:
            answers.append({"response": response, "state": inspect_failure(stack, container, session_key(cookie)),
                            "route": route})
    assert answers[-1]["response"]["body"]["component"] == "ak-stage-access-denied", f"{stack} did not lock out"
    return answers


def compare_lock_out(report, request_challenge, session_key, require_rust):
    runs = {stack: lock_out(stack, int(os.environ[port]), request_challenge, session_key)
            for stack, port in STACKS.items()}
    routes = [answer.pop("route") for answer in runs["cand"]]
    for stack in ("ref", "ref2"):
        for answer in runs[stack]:
            answer.pop("route")
    same = {"references_equal": runs["ref"] == runs["ref2"], "candidate_equal": runs["ref"] == runs["cand"]}
    report["cases"].append({"case": "five wrong passwords", **same, "candidate_rust_routes": routes})
    # Django denies the last one itself.
    return all(same.values()) and (not require_rust or routes == ["flow_executor"] * 4 + [None])


def compare_identification_submit(report, probe, request_challenge, session_key, *, require_rust):
    """Append a case to the differential report and return whether all stacks agree."""
    runs = {stack: exercise(stack, int(os.environ[port]), probe, request_challenge, session_key)
            for stack, port in STACKS.items()}
    valid = True
    for index, (name, _, _) in enumerate(SCENARIOS):
        ref, ref2, cand = (runs[stack][index][0] for stack in STACKS)
        differences = {
            label: [f"{step} / {field}" for step in STEPS for field in ("response", "state")
                    if left[step][field] != right[step][field]]
            for label, left, right in (("ref vs ref2", ref, ref2), ("cand vs ref", cand, ref), ("cand vs ref2", cand, ref2))
        }
        candidate_routes = runs["cand"][index][1]
        route_matches = candidate_routes == {
            step: "flow_invalidation" if step == STEPS[6] else "flow_executor" for step in STEPS}
        password_states = {stack: steps[STEPS[2]]["state"] for stack, steps in (("ref", ref), ("ref2", ref2), ("cand", cand))}
        report["cases"].append({
            "case": name,
            "references_equal": not differences["ref vs ref2"],
            "candidate_equal": not (differences["cand vs ref"] or differences["cand vs ref2"]),
            "candidate_rust_routes": candidate_routes,
            "native_identification_required": require_rust,
            "native_identification_routes": route_matches,
            "password_initial_score": {
                stack: {"session": state["plan"]["initial_score"], "db_aggregate": state["reputation_total"]}
                for stack, state in password_states.items()
            },
            "differences": differences,
        })
        valid &= not any(differences.values()) and (route_matches or not require_rust)
    valid &= compare_lock_out(report, request_challenge, session_key, require_rust)
    return valid
