"""Compare the silent OAuth2 authorize of a logged-in session (P3 / M11).

Each stack gets the same authorizes for the fixture `session-super`
cookie on the `p3-implicit` provider (implicit-consent flow, strict
redirect URI). The first fills a cold planner cache. Rust must serve the
cold and warm cases on the candidate with `--authorize-require-rust`.

Compared per request: the redirect (the code masked after checking it is
the new row's), the response headers and cookie attributes, the new
`AuthorizationCode`, the `AUTHORIZE_APPLICATION` event (scopes sorted:
Python's set order is per process; no request id), the two plans
`stage_ok()` adds to the session's history, normalized semantically with
the random binding and stage UUIDs masked, the rest of the session, and
the planner cache. A seeded-difference self-test perturbs the candidate's
own session history and the compared request results and requires every
perturbation to be detected.

Set AUTHORIZE_EXPLICIT_CONSENT_FIXTURE=1 to also exercise prompt=consent
through the rendered flow shell and its executor. With
--authorize-require-rust, the consent initializer must also be native.
"""

import base64
import http.client
import inspect
import json
import os
import runpy
import subprocess
from copy import deepcopy
from http.cookies import SimpleCookie
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit
from uuid import UUID, uuid4


CLIENT_ID = "p3-implicit"
REDIRECT_URI = "https://p3-implicit.example.test/cb?x=1"
SESSION = "session-super"
USERNAME = "m8-sess-super"
COOKIE = "authentik_session"
USER_AGENT = "authentik-authorize-fixture"
CONSENT_AGENT = "authentik-authorize-explicit-consent-fixture"
CONSENT_AVATAR = "/static/dist/assets/icons/default_icon.svg"
CONSENT_FLOW = "default-provider-authorization-implicit-consent"
CONSENT_TOKEN = "goauthentik.io/stages/consent/token"
OAUTH_PARAMS = "goauthentik.io/providers/oauth2/params"
FLOW_PLAN = "authentik/flows/plan"
FLOW_GET = "authentik/flows/get"
CSRF_COOKIE = "authentik_csrf"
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
    import hashlib
    import json
    import pickle
    import sys
    from copy import deepcopy
    from enum import Enum
    from uuid import UUID

    from django.core.cache import cache
    from django.db import connection

    from authentik.core.models import AuthenticatedSession, Session, User
    from authentik.events.models import Event, EventAction
    from authentik.flows.planner import FlowPlan, cache_key
    from authentik.lib.utils.time import timedelta_from_string
    from authentik.providers.oauth2.models import AuthorizationCode, OAuth2Provider
    from authentik.stages.consent.models import UserConsent

    key, username, client_id, history_from, prepare, seed, consent, avatar = json.load(sys.stdin)
    user = User.objects.get(username=username)
    provider = OAuth2Provider.objects.get(client_id=client_id)
    flow = provider.authorization_flow
    planner_key = cache_key(flow, user)
    if prepare:
        if consent:
            # The fixture tenant prefers this attribute before gravatar. Scope
            # the preparation to our disposable user and avoid an HTTP lookup.
            attributes = deepcopy(user.attributes)
            attributes.setdefault("m7", {})["avatar"] = avatar
            User.objects.filter(pk=user.pk).update(attributes=attributes)
        else:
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
            if not consent and field.attname in masked and isinstance(value, UUID):
                fields[field.attname] = "<uuid>"
            else:
                fields[field.attname] = plain(value)
        return {
            "class": instance._meta.label, "fields": fields,
            "adding": instance._state.adding, "db": instance._state.db,
        }

    def params_view(params):
        return {
            "client_id": params.client_id, "redirect_uri": params.redirect_uri,
            "response_type": params.response_type, "response_mode": params.response_mode,
            "scope": sorted(params.scope), "state": params.state, "nonce": params.nonce,
            "prompt": sorted(params.prompt), "grant_type": params.grant_type,
            "provider": params.provider.pk, "request": params.request, "max_age": params.max_age,
            "code_challenge": params.code_challenge,
            "code_challenge_method": params.code_challenge_method,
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
        context = dict(plan.context)
        if consent:
            if "application" in context:
                app = context["application"]
                context["application"] = {
                    "class": app._meta.label, "pk": app.pk.hex, "name": app.name,
                    "slug": app.slug, "provider": app.provider_id,
                }
            params_key = "goauthentik.io/providers/oauth2/params"
            if params_key in context:
                params = context[params_key]
                context[params_key] = {
                    **params_view(params), "class": type(params).__name__,
                    "provider_class": params.provider._meta.label,
                    "scope_type": type(params.scope).__name__, "prompt_type": type(params.prompt).__name__,
                }
        return {
            "flow_pk": plan.flow_pk,
            "bindings": bindings,
            "markers": [type(marker).__name__ for marker in plan.markers],
            "context": plain(context),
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
            "params": None if params is None else params_view(params),
            "application": None if application is None else application.pk.hex,
            "consent_header": plan.context.get("consent_header"),
            "consent_permissions": plan.context.get("consent_permissions"),
        }
    state = {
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
    }
    if consent:
        active = values.get("authentik/flows/plan")
        stored_query = values.get("authentik/flows/get")
        state["session"].update({
            "plan": None if active is None else plan_entry(active),
            "query": None if stored_query is None else {
                "class": type(stored_query).__name__, "lists": list(stored_query.lists()),
            },
            "authenticated": AuthenticatedSession.objects.filter(session_id=key, user=user).exists(),
        })
        state["provider_pk"] = provider.pk
        state["code_validity"] = timedelta_from_string(provider.access_code_validity).total_seconds()
        consents = UserConsent.objects.filter(
            user=user, application=provider.application,
        ).order_by("pk")
        state["user_consents"] = [
            [row.pk, row.permissions, row.expiring, row.expires.isoformat() if row.expires else None]
            for row in consents
        ]
    print("[authorize-fixture] " + json.dumps(state, sort_keys=True))


def snapshot(stack, key, history_from=0, *, prepare=False, seed=False, consent=False):
    container = f"{os.environ['API_PROJECT']}-{stack}-1"
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_state) + "\ndjango_state()"],
        input=json.dumps([key, USERNAME, CLIENT_ID, history_from, prepare, seed, consent, CONSENT_AVATAR]),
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
    jar = {COOKIE: cookie}
    response = request(port, "/application/o/authorize/?" + query, jar, client_ip, language=language)
    return response, jar[COOKIE]


def request(port, path, jar, client_ip, *, language=None, agent=USER_AGENT, submission=None, include_csrf=True):
    headers = {"Host": "authentik.test", "User-Agent": agent, "X-Forwarded-For": client_ip,
               "Cookie": "; ".join(f"{name}={value}" for name, value in jar.items())}
    if language:
        headers["Accept-Language"] = language
    body = None
    if submission is not None:
        headers["Content-Type"] = "application/json"
        if include_csrf:
            headers["X-authentik-CSRF"] = jar[CSRF_COOKIE]
        body = json.dumps(submission)
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request("GET" if body is None else "POST", path, body=body, headers=headers)
        response = connection.getresponse()
        body = response.read()
        cookies = SimpleCookie()
        for header in response.headers.get_all("Set-Cookie", []):
            cookies.load(header)
        morsel = cookies.get(COOKIE)
        payload = jwt_payload(morsel.value) if morsel is not None else None
        original = jwt_payload(jar[COOKIE])
        jar.update({name: item.value for name, item in cookies.items()})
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
                "keys": sorted(payload), "sid_unchanged": payload.get("sid") == original["sid"],
                "authenticated": payload.get("authenticated"),
                "lifetime": payload["exp"] - payload["iat"] if "exp" in payload and "iat" in payload else None,
            },
        }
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


class FlowShell(HTMLParser):
    def __init__(self):
        super().__init__()
        self.slugs = []

    def handle_starttag(self, tag, attrs):
        if tag == "ak-flow-executor":
            self.slugs.append(dict(attrs).get("slug"))


def check_uuid4(value, *, hyphens=False):
    assert isinstance(value, str), "expected a UUID string"
    parsed = UUID(value)
    assert parsed.version == 4 and value == (str(parsed) if hyphens else parsed.hex), "wrong UUID format"


def comparable_consent_plan(plan):
    if plan is None:
        return None
    plan = deepcopy(plan)
    for entry in plan["bindings"]:
        assert entry["stage_matches"], "binding points to another stage"
        for model, fields in (("binding", ("pbm_uuid", "fsb_uuid", "stage_id")), ("stage", ("stage_uuid",))):
            for name in fields:
                check_uuid4(entry[model]["fields"][name]["uuid"])
                entry[model]["fields"][name] = "<uuid>"
    context = plan["context"]["dict"]
    if CONSENT_TOKEN in context:
        check_uuid4(context[CONSENT_TOKEN], hyphens=True)
        context[CONSENT_TOKEN] = "<consent-token>"
    return plan


def exercise_explicit_consent(stack, port, cookie, key):
    before = snapshot(stack, key, prepare=True, consent=True)
    session = before["session"]
    history_from = session["history_length"]
    assert session["authenticated"] and session["login_event_created"] and isinstance(history_from, int)
    assert session["plan"] is None and session["query"] is None
    assert before["cache_digest"] and before["cache"]["bindings"] == before["cache"]["markers"] == 0
    assert not before["user_consents"], f"{stack} consent fixture already has a remembered consent"

    # Use a disposable double-submit value until Django supplies a CSRF cookie.
    # Keep the jar across the shell and all callbacks, as the web client does.
    jar = {COOKIE: cookie, CSRF_COOKIE: uuid4().hex}

    def send(path, *, submission=None, include_csrf=True):
        answer = request(
            port, path, jar, session["last_ip"], agent=CONSENT_AGENT, submission=submission, include_csrf=include_csrf,
        )
        assert jwt_payload(jar[COOKIE])["sid"] == jwt_payload(cookie)["sid"], f"{stack} session rotated"
        return answer

    def read_state(*, fulfilled=False):
        state = snapshot(stack, key, history_from, consent=True)
        observed = state["session"]
        assert observed["authenticated"] and observed["login_event_created"] == session["login_event_created"]
        assert state["cache_digest"] == before["cache_digest"], f"{stack} rewrote the warm planner cache"
        assert state["user_consents"] == before["user_consents"], f"{stack} persisted a one-time consent"
        for field in ("codes", "events"):
            count = len(before[field])
            assert state[field][:count] == before[field], f"{stack} rewrote existing {field}"
            assert len(state[field]) == count + int(fulfilled), f"{stack} unexpected {field} count"
        return observed, state

    state_value, nonce = "a b/ü&", "consent-nonce"
    fields = {"client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
              "scope": "openid email", "state": state_value, "nonce": nonce, "prompt": "consent"}
    init = send("/application/o/authorize/?" + urlencode(fields))
    assert init["status"] == 302 and not init["body"], f"{stack} authorize did not redirect to the flow"
    claims = init["cookie_claims"]
    assert claims and claims["sid_unchanged"] and claims["authenticated"], f"{stack} lost the authenticated cookie"
    location = urlsplit(init["location"] or "")
    assert not (location.scheme or location.netloc or location.fragment)
    assert location.path == f"/if/flow/{CONSENT_FLOW}/"
    shell_fields = list(fields.items()) + [("inspector", "available")]
    assert parse_qsl(location.query, keep_blank_values=True) == shell_fields
    started, _ = read_state()
    assert started["keys"] == sorted(session["keys"] + [FLOW_PLAN])
    assert started["query"] is None and started["new_history"] == []
    plan = started["plan"]
    assert plan["flow_pk"] == before["flow_pk"] and plan["markers"] == ["StageMarker", "StageMarker"]
    consent, fulfillment = plan["bindings"]
    assert consent["stage_view"] == "authentik.stages.consent.stage.ConsentStageView"
    assert consent["stage"]["class"] == "authentik_stages_consent.ConsentStage"
    assert consent["stage"]["fields"]["mode"] == "always_require"
    assert fulfillment["stage_view"] == "authentik.providers.oauth2.views.authorize.OAuthFulfillmentStage"
    assert consent["stage"]["fields"]["stage_uuid"] != fulfillment["stage"]["fields"]["stage_uuid"]
    assert all(entry["binding"]["fields"]["target_id"] is None for entry in plan["bindings"])
    context = plan["context"]["dict"]
    assert set(context) == {"is_sso", "application", OAUTH_PARAMS, "consent_header", "consent_permissions"}
    assert context["is_sso"] is True and context["application"]["dict"] == {
        "class": "authentik_core.Application", "pk": before["application_pk"], "name": "P3 Implicit",
        "slug": CLIENT_ID, "provider": before["provider_pk"],
    }
    assert context[OAUTH_PARAMS]["dict"] == {
        "class": "OAuthAuthorizationParams", "provider_class": "authentik_providers_oauth2.OAuth2Provider",
        "provider": before["provider_pk"], "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
        "response_type": "code", "response_mode": "query", "grant_type": "authorization_code",
        "scope": {"list": ["email", "openid"]}, "prompt": {"list": ["consent"]},
        "scope_type": "set", "prompt_type": "set", "state": state_value, "nonce": nonce,
        "request": None, "max_age": None, "code_challenge": None, "code_challenge_method": "plain",
    }
    assert context["consent_header"] == "You're about to sign into P3 Implicit."

    shell = send(init["location"])
    assert shell["status"] == 200 and dict(shell["headers"])["content-type"].startswith("text/html")
    rendered = FlowShell()
    rendered.feed(base64.b64decode(shell["body"]).decode("utf-8"))
    rendered.close()
    assert rendered.slugs == [CONSENT_FLOW], f"{stack} flow shell rendered another executor"
    opened, _ = read_state()
    assert all(opened[name] == started[name] for name in ("plan", "keys", "query", "new_history"))

    executor_path = f"/api/v3/flows/executor/{rendered.slugs[0]}/"
    executor = executor_path + "?" + urlencode({"query": location.query})
    shown = send(executor)
    assert shown["status"] == 200 and dict(shown["headers"])["content-type"].startswith("application/json")
    form = json.loads(base64.b64decode(shown["body"]))
    assert form["component"] == "ak-stage-consent" and "response_errors" not in form
    assert form["header_text"] == context["consent_header"]
    assert form["flow_info"]["title"] == "Redirecting to P3 Implicit"
    assert form["pending_user"] == USERNAME and form["pending_user_avatar"] == CONSENT_AVATAR
    assert [item["id"] for item in form["permissions"]] == ["email", "openid"]
    assert form["permissions"] == [item["dict"] for item in context["consent_permissions"]["list"]]
    assert form["additional_permissions"] == []
    token = form["token"]
    check_uuid4(token, hyphens=True)
    challenged, _ = read_state()
    expected = deepcopy(plan)
    expected["context"]["dict"][CONSENT_TOKEN] = token
    assert challenged["plan"] == expected and challenged["new_history"] == []
    assert challenged["keys"] == sorted(started["keys"] + [FLOW_GET])
    assert challenged["query"] == {"class": "QueryDict", "lists": [[k, [v]] for k, v in shell_fields]}

    approval = {"component": form["component"], "token": token}
    if os.environ.get("AUTHORIZE_REQUIRE_CONSENT_APPROVAL_RUST") == "1":
        rejected = send(executor, submission=approval, include_csrf=False)
        # The pinned executor converts DRF's CSRF exception to a flow challenge.
        failure = json.loads(base64.b64decode(rejected["body"]))
        assert rejected["status"] == 200 and rejected["rust"] is None and failure["component"] == "ak-stage-flow-error", (
            f"{stack} did not return the executor's CSRF error challenge"
        )
        assert "error" not in failure or "CSRF" in failure["error"]
        untouched, _ = read_state()
        assert untouched["plan"] == challenged["plan"] and untouched["new_history"] == [], (
            f"{stack} advanced consent after a CSRF rejection"
        )
    accepted = send(executor, submission=approval)
    assert accepted["status"] == 302 and accepted["location"] == executor and not accepted["body"]
    advanced, _ = read_state()
    remaining = {**expected, "bindings": [fulfillment], "markers": ["StageMarker"]}
    assert advanced["plan"] == remaining and advanced["new_history"] == [expected]
    assert advanced["query"] == challenged["query"] and advanced["keys"] == challenged["keys"]

    complete = send(accepted["location"])
    assert complete["status"] == 200 and dict(complete["headers"])["content-type"].startswith("application/json")
    callback = json.loads(base64.b64decode(complete["body"]))
    finished, after = read_state(fulfilled=True)
    code, event = after["codes"][-1], after["events"][-1]
    check_uuid4(code["code"])
    assert callback == {
        "component": "xak-flow-redirect", "final_redirect": False,
        "to": REDIRECT_URI + "&" + urlencode({"code": code["code"], "state": state_value}),
    }
    assert code["scope"] == ["email", "openid"] and code["nonce"] == nonce
    assert code["session_is_fixture"] and code["auth_time"] == session["login_event_created"]
    assert code["expiring"] and not code["revoked"]
    assert code["code_challenge"] is None and code["code_challenge_method"] is None
    code_ttl = code["expires"] - event["created"]
    assert abs(code_ttl - before["code_validity"]) < 1, f"{stack} authorization code validity differs"
    assert complete["request_id"] and event["request_id"] == complete["request_id"]
    assert event["app"] == "authentik.providers.oauth2.views.authorize"
    assert event["context"]["flow"] == before["flow_pk"] and event["context"]["scopes"] == code["scope"]
    assert event["context"]["authorized_application"]["pk"] == before["application_pk"]
    http = event["context"]["http_request"]
    assert (http["path"], http["method"], http["user_agent"]) == (executor_path, "GET", CONSENT_AGENT)
    assert finished["keys"] == session["keys"] and finished["plan"] is None and finished["query"] is None
    fulfilled_plan = deepcopy(remaining)
    del fulfilled_plan["context"]["dict"][OAUTH_PARAMS]
    del fulfilled_plan["context"]["dict"]["application"]
    assert finished["new_history"] == [expected, fulfilled_plan]
    assert finished["history_length"] == history_from + 2

    def comparable_step(answer, observed, body):
        return {
            "response": {**{k: v for k, v in answer.items() if k not in ("rust", "request_id")}, "body": body},
            "session": {
                **{k: v for k, v in observed.items() if k not in ("plan", "new_history", "expires")},
                "plan": comparable_consent_plan(observed["plan"]),
                "new_history": [comparable_consent_plan(item) for item in observed["new_history"]],
            },
        }

    comparable = {
        "authorize": comparable_step(init, started, ""),
        "shell": comparable_step(shell, opened, rendered.slugs),
        "challenge": comparable_step(shown, challenged, {**form, "token": "<consent-token>"}),
        "approval": comparable_step(accepted, advanced, ""),
        "fulfillment": comparable_step(complete, finished, {
            **callback, "to": masked_location({"location": callback["to"]}, code["code"]),
        }),
        "code": {**{k: v for k, v in code.items() if k not in ("code", "expires")},
                 "ttl": round(code_ttl)},
        "event": {k: v for k, v in event.items() if k not in ("request_id", "created")},
    }
    return comparable, init["rust"], shown["rust"], accepted["rust"], complete["rust"]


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
    if os.environ.get("AUTHORIZE_EXPLICIT_CONSENT_FIXTURE") == "1":
        results = {
            stack: exercise_explicit_consent(stack, int(os.environ[port]), cookie, key)
            for stack, port in stacks.items()
        }
        ref, ref2, cand = (results[stack][0] for stack in ("ref", "ref2", "cand"))
        route = results["cand"][1]
        challenge_route = results["cand"][2]
        require_challenge = os.environ.get("AUTHORIZE_REQUIRE_CONSENT_CHALLENGE_RUST") == "1"
        approval_route = results["cand"][3]
        require_approval = os.environ.get("AUTHORIZE_REQUIRE_CONSENT_APPROVAL_RUST") == "1"
        fulfillment_route = results["cand"][4]
        require_fulfillment = os.environ.get("AUTHORIZE_REQUIRE_CONSENT_FULFILLMENT_RUST") == "1"
        report["cases"].append({
            "case": "explicit consent on the warm implicit-consent flow",
            "references_equal": ref == ref2,
            "candidate_equal": ref == cand,
            "candidate_rust_route": route,
            "native_authorize_required": require_rust,
            "candidate_challenge_rust_route": challenge_route,
            "native_challenge_required": require_challenge,
            "candidate_approval_rust_route": approval_route,
            "native_approval_required": require_approval,
            "candidate_fulfillment_rust_route": fulfillment_route,
            "native_fulfillment_required": require_fulfillment,
            "reference_challenge_headers": ref["challenge"]["response"]["headers"],
            "candidate_challenge_headers": cand["challenge"]["response"]["headers"],
            "differences": changed_paths(ref, cand),
            "reference_differences": changed_paths(ref, ref2),
        })
        report["explicit_consent_sample"] = ref
        valid &= ref == ref2 == cand and (not require_rust or route == "oauth2_authorize")
        valid &= not require_challenge or challenge_route == "flow_consent"
        valid &= not require_approval or approval_route == "flow_consent"
        valid &= not require_fulfillment or fulfillment_route == "flow_consent"
    if os.environ.get("AUTHORIZE_REPUTATION_FIXTURE") == "1":
        reputation = runpy.run_path(str(Path(__file__).with_name("authorize_reputation.py")))
        valid &= reputation["compare_reputation"](
            report, stacks, cookie, key, globals(), require_rust=require_rust,
        )
    return valid and seeded_ok
