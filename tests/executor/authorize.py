"""Compare the silent OAuth2 authorize of a logged-in session (P3 / M11).

Each stack gets the same three authorizes for the fixture `session-super`
cookie on the `p3-implicit` provider (implicit-consent flow, strict
redirect URI). The first meets a cold planner cache, which only Django
serves (it fills the cache); the other two meet the warm cache, which Rust
must serve on the candidate with `--authorize-require-rust`.

Compared per request: the redirect (the code masked after checking it is
the new row's), the response headers and cookie attributes, the new
`AuthorizationCode`, the `AUTHORIZE_APPLICATION` event (scopes sorted:
Python's set order is per process; no request id), the two plans
`stage_ok()` adds to the session's history, normalized semantically with
the random binding and stage UUIDs masked, the rest of the session, and
the planner cache. A seeded-difference self-test perturbs the candidate's
own session history and the compared request results and requires every
perturbation to be detected.
"""

import base64
import http.client
import inspect
import json
import os
import subprocess
from copy import deepcopy
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlencode


CLIENT_ID = "p3-implicit"
REDIRECT_URI = "https://p3-implicit.example.test/cb?x=1"
SESSION = "session-super"
USERNAME = "m8-sess-super"
COOKIE = "authentik_session"
USER_AGENT = "authentik-authorize-fixture"
CASES = (
    ("cold planner cache: two scopes and a state", {"scope": "openid email", "state": "s1"}, True),
    ("warm planner cache: every scope by default, a nonce, no state", {"nonce": "n2"}, True),
    ("warm planner cache: an unconfigured scope cut, a quoted state",
     {"scope": "profile openid offline_access", "state": "a b/ü&"}, True),
    ("PKCE S256 from an Indonesian browser",
     {"scope": "openid", "state": "s4", "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      "code_challenge_method": "S256", "Accept-Language": "id-ID,id;q=0.9,en;q=0.7"}, True),
    ("PKCE without a method, and a language list English wins",
     {"scope": "openid email", "state": "s5", "code_challenge": "plain-challenge",
      "Accept-Language": "en-US,en;q=0.9,id;q=0.8"}, True),
)
# Headers that differ per request or per process; `Location` is compared with the code masked.
VOLATILE_HEADERS = {"date", "server", "x-authentik-id", "set-cookie", "x-authentik-rs", "location"}


def django_state():
    import base64
    import hashlib
    import json
    import pickle
    import sys
    from copy import deepcopy
    from enum import Enum
    from uuid import UUID

    from django.core.cache import cache
    from django.db import connection

    from authentik.core.models import Session, User
    from authentik.events.models import Event, EventAction
    from authentik.flows.planner import FlowPlan, cache_key
    from authentik.providers.oauth2.models import AuthorizationCode, OAuth2Provider

    key, username, client_id, history_from, prepare, seed = json.load(sys.stdin)
    user = User.objects.get(username=username)
    provider = OAuth2Provider.objects.get(client_id=client_id)
    flow = provider.authorization_flow
    planner_key = cache_key(flow, user)
    if prepare:
        cache.delete(planner_key)

    def plain(value):
        if value is None or isinstance(value, (bool, int, float, str)):
            return value
        if isinstance(value, Enum):
            return {"enum": type(value).__name__, "value": value.value}
        if isinstance(value, UUID):
            return {"uuid": value.hex}
        if isinstance(value, dict):
            return {"dict": {str(k): plain(v) for k, v in value.items()}}
        if isinstance(value, (list, tuple)):
            return {type(value).__name__: [plain(v) for v in value]}
        if isinstance(value, (set, frozenset)):
            return {"set": sorted(plain(v) for v in value)}
        return {"repr": type(value).__name__}

    masked = {"pbm_uuid", "fsb_uuid", "stage_id", "stage_uuid"}

    def model(instance):
        fields = {}
        for field in instance._meta.concrete_fields:
            value = getattr(instance, field.attname)
            fields[field.attname] = "<uuid>" if field.attname in masked and isinstance(value, UUID) \
                else plain(value)
        return {
            "class": instance._meta.label, "fields": fields,
            "adding": instance._state.adding, "db": instance._state.db,
        }

    def plan_entry(plan):
        if type(plan) is not FlowPlan:
            return {"not_a_plan": type(plan).__name__}
        bindings = []
        for binding in plan.bindings:
            stage = binding.stage
            view = stage.view
            bindings.append({
                "binding": model(binding),
                "stage": model(stage),
                "stage_name_type": type(stage.name).__name__,
                "stage_name": str(stage.name),
                "stage_view": f"{view.__module__}.{view.__qualname__}",
                "stage_matches": binding.stage_id == stage.stage_uuid,
                "cached_relations": sorted(binding._state.fields_cache),
            })
        return {
            "flow_pk": plan.flow_pk,
            "bindings": bindings,
            "markers": [type(marker).__name__ for marker in plan.markers],
            "context": plain(plan.context),
        }

    session = Session.objects.get(session_key=key)
    values = pickle.loads(session.session_data)  # noqa: S301 (fixture stack data)
    history = values.get("authentik/flows/history")

    def history_view(entries):
        return [plan_entry(entry) for entry in entries[history_from:]]

    new_entries = history_view(history) if isinstance(history, list) else None
    seeded = None
    if seed and isinstance(history, list) and len(history) - history_from >= 2:
        perturbations = []

        def perturb(change):
            copy = deepcopy(history)
            change(copy)
            perturbations.append(history_view(copy) != new_entries)

        perturb(lambda h: h[-1].context.__setitem__("consent_header", "changed"))
        perturb(lambda h: h[-1].context["consent_permissions"].pop())
        perturb(lambda h: h[-1].context.__setitem__("is_sso", False))
        perturb(lambda h: setattr(h[-1], "flow_pk", "0" * 32))
        perturb(lambda h: h[-2].markers.clear())
        perturb(lambda h: setattr(h[-2].bindings[0], "re_evaluate_policies", False))
        perturb(lambda h: setattr(h[-2].bindings[0].stage, "name", str(h[-2].bindings[0].stage.name)))
        perturb(lambda h: setattr(h[-2].bindings[0], "order", 0))
        perturb(lambda h: h[-2].bindings[0]._state.__setattr__("adding", False))
        perturb(lambda h: h.pop())
        perturb(lambda h: h.append(deepcopy(h[-1])))
        seeded = {"perturbations": len(perturbations), "detected": sum(perturbations)}

    codes = []
    for code in AuthorizationCode.objects.filter(provider=provider, user=user).order_by("id"):
        codes.append({
            "code": code.code, "scope": sorted(code.scope), "nonce": code.nonce,
            "code_challenge": code.code_challenge, "code_challenge_method": code.code_challenge_method,
            "revoked": code.revoked, "expiring": code.expiring, "auth_time": code.auth_time.isoformat(),
            "session_is_fixture": code.session_id == key, "expires": code.expires.timestamp(),
        })
    events = []
    for event in Event.objects.filter(action=EventAction.AUTHORIZE_APPLICATION, user__pk=user.pk).order_by("created"):
        context = deepcopy(event.context)
        request_id = context.get("http_request", {}).pop("request_id", None)
        context["scopes"] = sorted(context.get("scopes", "").split(" "))
        brand = dict(event.brand)
        brand.pop("pk", None)
        events.append({
            "app": event.app, "client_ip": event.client_ip, "user": event.user, "brand": brand,
            "context": context, "request_id": request_id, "created": event.created.timestamp(),
            "ttl": round((event.expires - event.created).total_seconds()), "expiring": event.expiring,
        })
    login_event = values.get("login_event")
    plan = cache.get(planner_key)
    with connection.cursor() as cursor:
        cursor.execute("SELECT value FROM django_postgres_cache_cacheentry WHERE cache_key LIKE %s",
                       ["%:" + planner_key])
        rows = cursor.fetchall()
    cache_view = None
    if plan is not None:
        params = plan.context.get("goauthentik.io/providers/oauth2/params")
        application = plan.context.get("application")
        cache_view = {
            "flow_pk": plan.flow_pk, "bindings": len(plan.bindings), "markers": len(plan.markers),
            "context_keys": sorted(plan.context),
            "params": None if params is None else {
                "client_id": params.client_id, "redirect_uri": params.redirect_uri,
                "response_type": params.response_type, "response_mode": params.response_mode,
                "scope": sorted(params.scope), "state": params.state, "nonce": params.nonce,
                "prompt": sorted(params.prompt), "grant_type": params.grant_type,
                "provider": params.provider.pk, "request": params.request, "max_age": params.max_age,
                "code_challenge": params.code_challenge,
                "code_challenge_method": params.code_challenge_method,
            },
            "application": None if application is None else application.pk.hex,
            "consent_header": plan.context.get("consent_header"),
            "consent_permissions": plan.context.get("consent_permissions"),
        }
    print("[authorize-fixture] " + json.dumps({
        "session": {
            "keys": sorted(values),
            "history_length": len(history) if isinstance(history, list) else None,
            "new_history": new_entries,
            "last_ip": session.last_ip,
            "last_user_agent": session.last_user_agent,
            "expiring": session.expiring,
            "expires": session.expires.timestamp(),
            "login_event_created": login_event.created.isoformat() if login_event is not None else None,
        },
        "seeded": seeded,
        "codes": codes,
        "events": events,
        "cache": cache_view,
        "cache_digest": hashlib.sha256(rows[0][0].encode()).hexdigest() if len(rows) == 1 else None,
        "flow_pk": flow.pk.hex,
        "application_pk": provider.application.pk.hex,
    }, sort_keys=True))


def snapshot(stack, key, history_from=0, *, prepare=False, seed=False):
    container = f"{os.environ['API_PROJECT']}-{stack}-1"
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_state) + "\ndjango_state()"],
        input=json.dumps([key, USERNAME, CLIENT_ID, history_from, prepare, seed]),
        capture_output=True, text=True, timeout=90, check=False,
    )
    prefix = "[authorize-fixture] "
    lines = [line.removeprefix(prefix) for line in result.stdout.splitlines() if line.startswith(prefix)]
    if result.returncode or len(lines) != 1:
        errors = result.stderr.strip().splitlines()
        raise RuntimeError(f"{stack} could not inspect the authorize fixture ({errors[-1] if errors else 'no output'})")
    return json.loads(lines[0])


def jwt_payload(value):
    payload = value.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def authorize(port, cookie, client_ip, params):
    params = dict(params)
    language = params.pop("Accept-Language", None)
    query = urlencode({"client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code", **params})
    headers = {
        "Host": "authentik.test", "User-Agent": USER_AGENT, "X-Forwarded-For": client_ip,
        "Cookie": f"{COOKIE}={cookie}", **({"Accept-Language": language} if language else {}),
    }
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request("GET", "/application/o/authorize/?" + query, headers=headers)
        response = connection.getresponse()
        body = response.read()
        cookies = SimpleCookie()
        for header in response.headers.get_all("Set-Cookie", []):
            cookies.load(header)
        morsel = cookies.get(COOKIE)
        payload = jwt_payload(morsel.value) if morsel is not None else None
        return {
            "status": response.status,
            "rust": response.headers.get("X-Authentik-Rs"),
            "request_id": response.headers.get("X-Authentik-Id"),
            "location": response.headers.get("Location"),
            "body": base64.b64encode(body).decode(),
            "headers": sorted(
                (name.lower(), value) for name, value in response.headers.items()
                if name.lower() not in VOLATILE_HEADERS
            ),
            "set_cookies": [
                (name, {k: v for k, v in item.items() if k != "expires"}) for name, item in cookies.items()
            ],
            "cookie_claims": None if payload is None else {
                "keys": sorted(payload), "sid_unchanged": payload.get("sid") == jwt_payload(cookie)["sid"],
                "authenticated": payload.get("authenticated"),
                "lifetime": payload["exp"] - payload["iat"] if "exp" in payload and "iat" in payload else None,
            },
        }, (morsel.value if morsel is not None else cookie)
    finally:
        connection.close()


def masked_location(response, code):
    base, _, query = (response["location"] or "").partition("?")
    fields = query.split("&")
    assert f"code={code}" in fields, "redirect does not carry the new authorization code"
    return base + "?" + "&".join("code=<code>" if field == f"code={code}" else field for field in fields)


def exercise(stack, port, cookie, key):
    before = snapshot(stack, key, prepare=True)
    assert before["cache"] is None, f"{stack} authorization planner cache was already warm"
    assert before["session"]["login_event_created"], f"{stack} fixture session has no login event"
    client_ip = before["session"]["last_ip"]
    results = []
    state = before
    for index, (_, params, _) in enumerate(CASES):
        history_from = state["session"]["history_length"]
        response, cookie = authorize(port, cookie, client_ip, params)
        after = snapshot(stack, key, history_from, seed=index == len(CASES) - 1)
        assert response["status"] == 302, f"{stack} authorize answered HTTP {response['status']}"
        codes = after["codes"][len(state["codes"]):]
        events = after["events"][len(state["events"]):]
        assert len(codes) == 1 and len(events) == 1, f"{stack} authorize did not write one code and one event"
        code, event = codes[0], events[0]
        assert event["request_id"] == response["request_id"], f"{stack} event and response request ids differ"
        assert after["cache"] is not None, f"{stack} authorization planner cache is empty"
        if index:
            assert after["cache_digest"] == state["cache_digest"], f"{stack} warm authorize rewrote the planner cache"
        comparable = {
            "response": {**{k: v for k, v in response.items() if k not in ("rust", "request_id")},
                         "location": masked_location(response, code["code"])},
            "code": {**{k: v for k, v in code.items() if k not in ("code", "expires")},
                     "ttl": int(code["expires"] - event["created"])},
            "event": {k: v for k, v in event.items() if k not in ("request_id", "created")},
            "session": {
                **{k: v for k, v in after["session"].items() if k not in ("expires", "history_length")},
                "history_added": after["session"]["history_length"] - history_from,
                "ttl": int(after["session"]["expires"] - event["created"]),
            },
            # `FlowPlanner.plan` replaces a cached plan's context, so only
            # the plan is compared: Gapura caches it without one.
            "cache": None if after["cache"] is None else {
                k: v for k, v in after["cache"].items() if k in ("flow_pk", "bindings", "markers")},
            "flow_pk": after["flow_pk"],
            "application_pk": after["application_pk"],
        }
        results.append({"comparable": comparable, "rust": response["rust"], "seeded": after["seeded"]})
        state = after
    return results


def seeded_requests(reference):
    """Perturb one compared request result in each way; each must differ."""
    changes = [
        lambda r: r["response"].__setitem__("location", r["response"]["location"] + "&x=2"),
        lambda r: r["response"]["headers"].append(("x-extra", "1")),
        lambda r: r["code"].__setitem__("scope", r["code"]["scope"][:-1]),
        lambda r: r["code"].__setitem__("nonce", "other"),
        lambda r: r["code"].__setitem__("ttl", r["code"]["ttl"] + 1),
        lambda r: r["event"]["context"].__setitem__("scopes", ["openid"]),
        lambda r: r["event"]["context"]["authorized_application"].__setitem__("pk", "0" * 32),
        lambda r: r["session"].__setitem__("history_added", 1),
        lambda r: r["session"]["keys"].append("authentik/flows/plan"),
    ]
    detected = 0
    for change in changes:
        copy = deepcopy(reference)
        change(copy)
        detected += copy != reference
    return {"perturbations": len(changes), "detected": detected}


def changed_paths(reference, candidate, prefix=""):
    if isinstance(reference, dict) and isinstance(candidate, dict):
        paths = []
        for key in sorted(reference.keys() | candidate.keys()):
            if key in reference and key in candidate:
                paths.extend(changed_paths(reference[key], candidate[key], f"{prefix}.{key}"))
            else:
                paths.append(f"{prefix}.{key}")
        return paths
    return [] if json.dumps(reference, sort_keys=True) == json.dumps(candidate, sort_keys=True) else [prefix]


def compare_authorize(report, stacks, session_key, *, require_rust):
    # The cookie is created by the API harness for a disposable synthetic user.
    cookie = json.loads(Path(os.environ["API_SESSIONS"]).read_text())[SESSION]
    key = session_key(cookie)
    runs = {stack: exercise(stack, int(os.environ[port]), cookie, key) for stack, port in stacks.items()}
    valid = True
    for index, (case, _, rust_expected) in enumerate(CASES):
        ref, ref2, cand = (runs[stack][index] for stack in ("ref", "ref2", "cand"))
        references_equal = ref["comparable"] == ref2["comparable"]
        candidate_equal = ref["comparable"] == cand["comparable"]
        route = cand["rust"]
        expected_route = "oauth2_authorize" if rust_expected else None
        route_ok = not require_rust or route == expected_route
        report["cases"].append({
            "case": case, "references_equal": references_equal, "candidate_equal": candidate_equal,
            "candidate_rust_route": route, "native_authorize_required": require_rust and rust_expected,
            "differences": changed_paths(ref["comparable"], cand["comparable"]),
            "reference_differences": changed_paths(ref["comparable"], ref2["comparable"]),
        })
        valid &= references_equal and candidate_equal and route_ok
    history = runs["cand"][-1]["seeded"]
    requests = seeded_requests(runs["ref"][-1]["comparable"])
    report["self_test"] = {"session_history": history, "request_results": requests}
    seeded_ok = (
        history is not None and history["detected"] == history["perturbations"] > 0
        and requests["detected"] == requests["perturbations"] > 0
    )
    report["sample"] = runs["ref"][-1]["comparable"]
    return valid and seeded_ok
