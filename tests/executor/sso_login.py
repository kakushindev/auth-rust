"""A login an OAuth2 application starts, and logins whose steps alternate
between Django and Rust (a canary behind the same load balancer).

`authorize` without a session stores a plan naming the application and sends
the browser to the flow interface, which passes its whole query to the
executor. The login then ends in `authorize` again, with a cold planner
cache. `en-GB` is a language only Django serves, so it picks who answers a
step without changing the answer.
"""

import http.client
import inspect
import json
import os
import subprocess
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, quote, urlencode, urlsplit

USER = "m8-sess-plain"
PASSWORD = "m8-test-password"
AGENT = "authentik-sso-login-fixture"
CLIENT_ID = "p3-implicit"
FLOW = "default-authentication-flow"
AUTHORIZE = "/application/o/authorize/?" + urlencode({
    "client_id": CLIENT_ID, "redirect_uri": "https://p3-implicit.example.test/cb?x=1", "response_type": "code",
    "scope": "openid email", "state": "a b/ü&", "nonce": "n1",
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256",
})
IDENTIFICATION = {"component": "ak-stage-identification", "uid_field": USER}
WRONG = {"component": "ak-stage-password", "password": "wrong"}
CORRECT = {"component": "ak-stage-password", "password": PASSWORD}
STEPS = (("identification GET", None), ("identification GET again", None), ("identification POST", IDENTIFICATION),
         ("password GET", None), ("password GET again", None), ("wrong password POST", WRONG),
         ("password POST", CORRECT), ("validation GET", None), ("login GET", None))
# (name, an application starts it, whether Django serves step `i`)
SCENARIOS = (
    ("an application's login", True, lambda i: False),
    ("an application's login, Django on even steps", True, lambda i: i % 2 == 0),
    ("an application's login, Django on odd steps", True, lambda i: i % 2 == 1),
    ("a direct login, Django on even steps", False, lambda i: i % 2 == 0),
    ("a direct login, Django on odd steps", False, lambda i: i % 2 == 1),
)


def django_session():
    import json
    import sys

    from django.core.cache import cache

    from authentik.core.models import Application, AuthenticatedSession, Session, User
    from authentik.core.sessions import SessionStore
    from authentik.events.models import Event
    from authentik.flows.planner import cache_key
    from authentik.providers.oauth2.models import AuthorizationCode, OAuth2Provider

    key, username, client_id, agent, cold = json.load(sys.stdin)
    user = User.objects.get(username=username)
    flow = OAuth2Provider.objects.get(client_id=client_id).authorization_flow
    if cold:
        cache.delete(cache_key(flow, user))

    def plain(value):
        if isinstance(value, User):
            return [value.username, getattr(value, "backend", None), value.check_password("m8-test-password")]
        if isinstance(value, Application):
            # The relation and the launch URL must still resolve.
            return [value.pk.hex, value.name, value.slug, value.get_provider().client_id, value.get_launch_url()]
        if value is None or isinstance(value, (bool, int, str, list, dict)):
            return value
        return type(value).__name__

    def plan(value):
        return {"flow": value.flow_pk, "orders": [binding.order for binding in value.bindings],
                "markers": [type(marker).__name__ for marker in value.markers],
                "context": {name: plain(item) for name, item in value.context.items()}}

    state = {"keys": None}
    row = Session.objects.filter(session_key=key).first()
    if row:
        session = SessionStore().decode(row.session_data)
        state = {
            "keys": sorted(session),
            "authenticated": AuthenticatedSession.objects.filter(session_id=key, user=user).exists(),
            "query": sorted(session["authentik/flows/get"].lists()) if "authentik/flows/get" in session else None,
            "plan": plan(session["authentik/flows/plan"]) if "authentik/flows/plan" in session else None,
            "history": [[len(item.bindings), sorted(item.context)] for item in session["authentik/flows/history"]]
            if "authentik/flows/history" in session else None,
        }
    cached = cache.get(cache_key(flow, user))
    state["authorization_cache"] = None if cached is None else [cached.flow_pk, len(cached.bindings), len(cached.markers)]
    state["codes"] = [
        [sorted(code.scope), code.nonce, code.code_challenge, code.code_challenge_method, code.session_id == key]
        for code in AuthorizationCode.objects.filter(user=user, session_id=key).order_by("id")]
    state["events"] = []
    for event in Event.objects.filter(context__http_request__user_agent=agent).order_by("created"):
        context = dict(event.context)
        context["http_request"] = {k: v for k, v in context["http_request"].items() if k != "request_id"}
        if "scopes" in context:
            context["scopes"] = sorted(context["scopes"].split())
        state["events"].append([event.action, event.app, event.user, event.client_ip, context])
    print("[sso-login] " + json.dumps(state, sort_keys=True, default=str))


def inspect_session(stack, key, *, cold=False):
    result = subprocess.run(
        ["docker", "exec", "-i", f"{os.environ['API_PROJECT']}-{stack}-1", "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_session) + "\ndjango_session()"],
        input=json.dumps([key, USER, CLIENT_ID, AGENT, cold]), capture_output=True, text=True, timeout=90, check=False)
    lines = [line for line in result.stdout.splitlines() if line.startswith("[sso-login] ")]
    if result.returncode or len(lines) != 1:
        raise RuntimeError(f"{stack} could not inspect the login session: {result.stderr[-2000:]}")
    return json.loads(lines[0].removeprefix("[sso-login] "))


def send(port, jar, path, address, *, submission=None, django=False, agent=AGENT,
         host="authentik.test", forwarded_host=None):
    headers = {"Host": host, "User-Agent": agent, "X-Forwarded-For": address,
               "Accept-Language": "en-GB" if django else "en"}
    if forwarded_host is not None:
        headers["X-Forwarded-Host"] = forwarded_host
    if jar:
        headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in jar.items())
    body = None
    if submission is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(submission)
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request("GET" if body is None else "POST", path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        cookies = SimpleCookie()
        for header in response.headers.get_all("Set-Cookie", []):
            cookies.load(header)
        jar.update({name: item.value for name, item in cookies.items()})
        answer = {
            "status": response.status, "location": response.headers.get("Location"),
            "body": json.loads(raw) if (response.headers.get("Content-Type") or "").startswith("application/json") else None,
            "headers": sorted([name.lower(), value] for name, value in response.headers.items() if name.lower() in
                              ("content-type", "content-language", "allow", "x-frame-options", "vary")),
            "cookies": [[name, {k: v for k, v in item.items() if k != "expires"}] for name, item in cookies.items()],
        }
        return answer, response.headers.get("X-Authentik-Rs")
    finally:
        connection.close()


def sign_in(stack, port, address, scenario, session_key):
    _, application, by_django = scenario
    jar = {}
    results, routes = [], []

    def record(name, sent):
        answer, route = sent
        if answer["location"] and "code=" in answer["location"]:
            split = urlsplit(answer["location"])
            answer["location"] = [split.netloc, split.path,
                                  {k: (["<code>"] if k == "code" else v) for k, v in parse_qs(split.query).items()}]
        key = session_key(jar["authentik_session"])
        results.append({"step": name, "answer": answer,
                        "state": inspect_session(stack, key, cold=name == "login GET")})
        routes.append(route)
        return answer

    query = urlencode({"next": "/"})
    if application:
        started = record("authorize without a session", send(port, jar, AUTHORIZE, address))
        assert started["status"] == 302 and started["location"].startswith(f"/if/flow/{FLOW}/?"), (
            f"{stack} authorize did not ask for a login: {started}")
        query = started["location"].split("?", 1)[1]
    path = f"/api/v3/flows/executor/{FLOW}/?query={quote(query, safe='')}"
    for index, (name, submission) in enumerate(STEPS):
        answer = record(name, send(port, jar, path, address, submission=submission, django=by_django(index)))
        assert answer["status"] == (302 if name in ("identification POST", "password POST", "validation GET") else 200), (
            f"{stack} {name} answered {answer}")
    destination = AUTHORIZE if application else "/"
    assert answer["body"]["to"] == destination and answer["body"]["final_redirect"], f"{stack} login ended elsewhere"
    if application:
        shown = results[1]["answer"]["body"]
        assert shown["application_pre"] == "P3 Implicit" and shown["application_pre_launch"], f"{stack} application hint"
        answer = record("authorize after the login", send(port, jar, answer["body"]["to"], address))
        assert answer["status"] == 302 and answer["location"][0] == "p3-implicit.example.test", (
            f"{stack} the login did not reach the application: {answer}")
        assert len(results[-1]["state"]["codes"]) == 1, f"{stack} wrote no authorization code"
    return results, routes


def compare_sso_login(report, stacks, session_key, *, require_rust):
    valid = True
    for number, scenario in enumerate(SCENARIOS):
        # A new public address for each login, the same on every stack.
        address = f"8.8.4.{number + 1}"
        runs = {stack: sign_in(stack, int(os.environ[port]), address, scenario, session_key)
                for stack, port in stacks.items()}
        ref, ref2, cand = (runs[stack][0] for stack in ("ref", "ref2", "cand"))
        different = {
            label: [f"{a['step']} / {part}" for a, b in zip(left, right, strict=True)
                    for part in ("answer", "state") if a[part] != b[part]]
            for label, left, right in (("references", ref, ref2), ("candidate", ref, cand))}
        name, application, by_django = scenario
        expected = [None if by_django(i) else "flow_executor" for i in range(len(STEPS))]
        if application:
            expected = [None, *expected, "oauth2_authorize"]
        routes = runs["cand"][1]
        report["cases"].append({
            "case": name, "references_equal": not different["references"], "candidate_equal": not different["candidate"],
            "differences": different, "candidate_rust_routes": routes, "routes_as_expected": routes == expected,
            "first_difference": next(([a, b] for a, b in zip(ref, cand, strict=True) if a != b), None)})
        valid &= not any(different.values()) and (routes == expected or not require_rust)
    return valid
