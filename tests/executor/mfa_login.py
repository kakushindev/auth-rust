"""Local sign-ins with TOTP and recovery codes (P3 / M10).

Each stack gets the same synthetic devices and signs in through the default
authentication flow. TOTP-only sign-ins exercise native and mixed pods. With
both devices configured, each sign-in uses one factor and checks both devices.
TOTP codes are sent mid-step so every stack matches at drift 0.
"""

import hmac
import inspect
import json
import os
import struct
import subprocess
import time
from base64 import b32encode
from hashlib import sha1

USER = "m8-mfa-totp"
PASSWORD = "m8-mfa-password"
KEY = "3132333435363738393031323334353637383930"
RECOVERY_CODES = tuple(b32encode(seed).decode("ascii").rstrip("=").lower()
                       for seed in (b"test-1!", b"test-2!"))
STEPS = ("identification GET", "identification POST", "password GET", "password POST", "validation GET",
         "code POST", "login GET")
SCENARIOS = (
    ("a TOTP login", lambda i: False, False, "totp"),
    ("a TOTP login, Django on odd steps", lambda i: i % 2 == 1, False, "totp"),
    ("a recovery code login with both devices", lambda i: False, True, "static"),
    ("a TOTP login with both devices", lambda i: False, True, "totp"),
)


def django_prepare():
    import json
    import sys

    from authentik.core.models import User
    from authentik.stages.authenticator_static.models import StaticDevice, StaticToken
    from authentik.stages.authenticator_totp.models import TOTPDevice

    username, password, key, recovery_codes = json.load(sys.stdin)
    user, _ = User.objects.get_or_create(username=username, defaults={"name": username, "path": "users/m8"})
    user.set_password(password)
    user.save()
    # Its avatar's availability is cached, as for any user an earlier page showed.
    from authentik.lib.avatars import get_avatar

    get_avatar(user)
    TOTPDevice.objects.filter(user=user).delete()
    StaticDevice.objects.filter(user=user).delete()
    totp = TOTPDevice.objects.create(user=user, name="phone", key=key, confirmed=True)
    devices = {"totp": totp.pk}
    if recovery_codes:
        static = StaticDevice.objects.create(user=user, name="recovery", confirmed=True)
        StaticToken.objects.bulk_create([StaticToken(device=static, token=code) for code in recovery_codes])
        devices["static"] = static.pk
    print("[mfa-login] " + json.dumps(devices))


def django_state():
    import json
    import sys
    from datetime import timedelta

    from django.utils.timezone import now

    from authentik.core.models import AuthenticatedSession, Session
    from authentik.core.sessions import SessionStore
    from authentik.events.models import Event
    from authentik.stages.authenticator_static.models import StaticDevice
    from authentik.stages.authenticator_totp.models import TOTPDevice

    key, username, agent, recovery_codes = json.load(sys.stdin)
    device = TOTPDevice.objects.get(user__username=username)

    def plain(value):
        if hasattr(value, "_meta"):
            return [value._meta.label, value.pk]
        if isinstance(value, dict):
            return {str(k): plain(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [plain(v) for v in value]
        if value is None or isinstance(value, (bool, int, str)):
            return value
        return type(value).__name__

    state = {"device": {
        "last_t_is_now": device.last_t == int(time.time()) // 30 if device.last_t >= 0 else device.last_t,
        "drift": device.drift, "throttling": [device.throttling_failure_count, device.throttling_failure_timestamp],
        "last_used_recent": device.last_used is not None and now() - device.last_used < timedelta(minutes=5),
    }}
    if recovery_codes:
        static = StaticDevice.objects.get(user=device.user_id)
        state["static_device"] = {
            "token_count": static.token_set.count(),
            "tokens_present": [static.token_set.filter(token=code).exists() for code in recovery_codes],
            "throttling": [static.throttling_failure_count, static.throttling_failure_timestamp is not None],
            "last_used_recent": static.last_used is not None and now() - static.last_used < timedelta(minutes=5),
        }
    row = Session.objects.filter(session_key=key).first()
    if row:
        session = SessionStore().decode(row.session_data)
        plan = session.get("authentik/flows/plan")
        state["session"] = {
            "keys": sorted(session),
            "authenticated": AuthenticatedSession.objects.filter(session_id=key).exists(),
            "plan": None if plan is None else {
                "orders": [b.order for b in plan.bindings],
                "context": {k: v for k, v in plain(plan.context).items() if k != "pending_user"},
            },
            "history": [[len(p.bindings), sorted(p.context)] for p in session.get("authentik/flows/history", [])],
        }
    state["events"] = []
    for event in Event.objects.filter(context__http_request__user_agent=agent).order_by("created"):
        context = dict(event.context)
        context["http_request"] = {k: v for k, v in context["http_request"].items() if k != "request_id"}
        state["events"].append([event.action, event.app, event.user, context])
    print("[mfa-login] " + json.dumps(state, sort_keys=True, default=str))


def shell(stack, function, payload):
    program = "import time\n" + inspect.getsource(function) + f"\n{function.__name__}()"
    result = subprocess.run(
        ["docker", "exec", "-i", f"{os.environ['API_PROJECT']}-{stack}-1", "python", "-m", "manage", "shell",
         "-c", program], input=json.dumps(payload), capture_output=True, text=True, timeout=90, check=False)
    lines = [line for line in result.stdout.splitlines() if line.startswith("[mfa-login] ")]
    if result.returncode or len(lines) != 1:
        error = result.stderr
        for code in RECOVERY_CODES:
            error = error.replace(code, "<recovery code>")
        raise RuntimeError(f"{stack} {function.__name__} failed: {error[-2000:]}")
    return json.loads(lines[0].removeprefix("[mfa-login] "))


def code_now():
    """The current step's code, waited for until the step has 8 s left at least."""
    while 22 <= time.time() % 30:
        time.sleep(0.5)
    counter = int(time.time()) // 30
    digest = hmac.new(bytes.fromhex(KEY), struct.pack(">Q", counter), sha1).digest()
    offset = digest[19] & 0x0F
    value = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def sign_in(stack, port, address, by_django, send, session_key, recovery_codes, method):
    from urllib.parse import quote, urlencode

    agent = f"{AGENT_PREFIX}-{address}"
    jar = {}
    path = "/api/v3/flows/executor/default-authentication-flow/?query=" + quote(urlencode({"next": "/"}), safe="")
    submissions = {
        "identification POST": {"component": "ak-stage-identification", "uid_field": USER},
        "password POST": {"component": "ak-stage-password", "password": PASSWORD},
    }
    results, routes = [], []
    for index, step in enumerate(STEPS):
        submission = submissions.get(step)
        if step == "code POST":
            code = recovery_codes[0] if method == "static" else code_now()
            submission = {"component": "ak-stage-authenticator-validate", "code": code}
        answer, route = send(port, jar, path, address, submission=submission, django=by_django(index), agent=agent)
        state = shell(stack, django_state, [session_key(jar["authentik_session"]), USER, agent, recovery_codes])
        if recovery_codes:
            snapshot = json.dumps([answer, state, route])
            if any(code in snapshot for code in recovery_codes):
                raise AssertionError(f"{stack} {step} exposed a recovery code")
        routes.append(route)
        results.append({"step": step, "answer": answer, "state": state})
        expected = 302 if step in ("identification POST", "password POST", "code POST") else 200
        assert answer["status"] == expected, f"{stack} {step}: {answer}"
    challenge = results[4]["answer"]["body"]
    assert challenge["component"] == "ak-stage-authenticator-validate", f"{stack} no validation challenge"
    assert results[-1]["answer"]["body"]["component"] == "xak-flow-redirect", f"{stack} the login did not finish"
    return results, routes


def check_recovery_login(stack, results, devices, method):
    validation, verified, login = results[-3:]
    challenges = validation["answer"]["body"]["device_challenges"]
    assert sorted((c["device_class"], c["device_uid"]) for c in challenges) == sorted(
        (kind, str(pk)) for kind, pk in devices.items()
    ), f"{stack} validation did not challenge both devices"

    before = validation["state"]
    after = verified["state"]
    assert before["static_device"] == {
        "token_count": 2, "tokens_present": [True, True], "throttling": [0, False], "last_used_recent": False,
    }, f"{stack} unexpected initial recovery state"
    if method == "static":
        assert after["static_device"] == {
            "token_count": 1, "tokens_present": [False, True], "throttling": [0, False], "last_used_recent": True,
        }, f"{stack} recovery verification did not consume exactly the submitted token"
        assert after["device"] == before["device"], f"{stack} recovery verification changed the TOTP device"
        updated_devices = ["static"]
    else:
        # Django checks the static device first, then accepts the TOTP code.
        assert after["static_device"] == {
            "token_count": 2, "tokens_present": [True, True], "throttling": [1, True], "last_used_recent": False,
        }, f"{stack} TOTP verification did not preserve both tokens and record the static failure"
        assert after["device"]["last_used_recent"], f"{stack} TOTP device was not used"
        updated_devices = ["static", "totp"]

    updates = [(context["model"]["app"], context["model"]["pk"])
               for action, _, _, context in after["events"][len(before["events"]):] if action == "model_updated"]
    assert updates == [(f"authentik_stages_authenticator_{kind}", devices[kind]) for kind in updated_devices], (
        f"{stack} unexpected authenticator update events"
    )
    app = f"authentik_stages_authenticator_{method}"
    model = {"static": "StaticDevice", "totp": "TOTPDevice"}[method]
    method_args = after["session"]["plan"]["context"]["auth_method_args"]
    assert method_args["mfa_devices"] == [[f"{app}.{model}", devices[method]]], f"{stack} wrong verified device"

    final = login["state"]
    assert final["session"]["authenticated"], f"{stack} login did not authenticate the session"
    assert final["static_device"] == after["static_device"], f"{stack} login changed recovery state"
    login_events = [context for action, _, _, context in final["events"][len(after["events"]):] if action == "login"]
    assert len(login_events) == 1, f"{stack} expected a single login event"
    logged_devices = [(device["app"], device["pk"])
                      for device in login_events[0]["auth_method_args"]["mfa_devices"]]
    assert logged_devices == [(app, devices[method])], f"{stack} login event did not record the verified device"


AGENT_PREFIX = "authentik-mfa-fixture"


def compare_mfa_login(report, stacks, send, session_key, *, require_rust):
    valid = True
    for number, (name, by_django, with_recovery, method) in enumerate(SCENARIOS):
        recovery_codes = RECOVERY_CODES if with_recovery else ()
        devices = {stack: shell(stack, django_prepare, [USER, PASSWORD, KEY, recovery_codes]) for stack in stacks}
        address = f"8.8.4.{50 + number}"
        runs = {}
        for stack, port in stacks.items():
            results, routes = sign_in(stack, int(os.environ[port]), address, by_django, send, session_key,
                                      recovery_codes, method)
            if with_recovery:
                check_recovery_login(stack, results, devices[stack], method)
            runs[stack] = results, routes
        ref, ref2, cand = (runs[stack][0] for stack in ("ref", "ref2", "cand"))
        different = {
            label: [f"{a['step']} / {part}" for a, b in zip(left, right, strict=True)
                    for part in ("answer", "state") if a[part] != b[part]]
            for label, left, right in (("references", ref, ref2), ("candidate", ref, cand))}
        expected = [None if by_django(i) else "flow_executor" for i in range(len(STEPS))]
        routes = runs["cand"][1]
        report["cases"].append({
            "case": name, "references_equal": not different["references"],
            "candidate_equal": not different["candidate"], "differences": different,
            "candidate_rust_routes": routes, "routes_as_expected": routes == expected,
            "first_difference": next(([a, b] for a, b in zip(ref, cand, strict=True) if a != b), None)})
        valid &= not any(different.values()) and (routes == expected or not require_rust)
    return valid
