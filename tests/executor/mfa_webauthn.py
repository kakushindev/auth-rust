"""One signed WebAuthn login through the default authentication flow (P3 / M10)."""

import inspect
import json
import os
import subprocess
from base64 import urlsafe_b64encode
from secrets import token_hex

USER = "m8-mfa-webauthn"
PASSWORD = "m8-webauthn-fixture-password"
RP_ID = "authentik.test"
CREDENTIAL = b"p3-webauthn-fixture-device"
COMPONENT = "ak-stage-authenticator-validate"
DEVICE_APP = "authentik_stages_authenticator_webauthn"
PATH = "/api/v3/flows/executor/default-authentication-flow/?query=next%3D%252F"
STEPS = (
    ("identification GET", None, 200),
    ("identification POST", {"component": "ak-stage-identification", "uid_field": USER}, 302),
    ("password GET", None, 200),
    ("password POST", {"component": "ak-stage-password", "password": PASSWORD}, 302),
    ("validation GET", None, 200),
    ("assertion POST", None, 302),
    ("login GET", None, 200),
)


def b64(data):
    return urlsafe_b64encode(data).decode("ascii").rstrip("=")


def fixture_key():
    import cbor2
    from cryptography.hazmat.primitives.asymmetric import ec

    # The private scalar is generated for this run and stays in the harness's memory.
    key = ec.generate_private_key(ec.SECP256R1()).private_numbers()
    public = key.public_numbers
    # COSE EC2, ES256, P-256, with the fixed-width affine coordinates.
    cose = {1: 2, 3: -7, -1: 1, -2: public.x.to_bytes(32, "big"), -3: public.y.to_bytes(32, "big")}
    return [key.private_value, b64(cbor2.dumps(cose))]


def assertion(private_value, credential, rp_id, challenge):
    from hashlib import sha256

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    client_data = json.dumps({
        "type": "webauthn.get", "challenge": challenge, "origin": f"http://{rp_id}", "crossOrigin": False,
    }).encode("utf-8")
    # The authenticator reports user presence and advances the counter from 0 to 1.
    auth_data = sha256(rp_id.encode("ascii")).digest() + b"\x01" + (1).to_bytes(4, "big")
    key = ec.derive_private_key(private_value, ec.SECP256R1())
    signature = key.sign(auth_data + sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    return {
        "id": credential, "rawId": credential, "type": "public-key",
        "response": {"clientDataJSON": b64(client_data), "authenticatorData": b64(auth_data),
                     "signature": b64(signature)},
    }


def django_prepare(username, password, credential, public_key, rp_id):
    from authentik.core.models import User
    from authentik.lib.avatars import get_avatar
    from authentik.stages.authenticator_webauthn.models import WebAuthnDevice

    user, _ = User.objects.get_or_create(username=username, defaults={"name": username, "path": "users/m8"})
    user.set_password(password)
    user.save()
    get_avatar(user)
    device, _ = WebAuthnDevice.objects.update_or_create(
        user=user, credential_id=credential,
        defaults={"name": "fixture security key", "public_key": public_key, "rp_id": rp_id, "sign_count": 0,
                  "confirmed": True, "last_used": None, "device_type": None},
    )
    return device.pk


def django_state(key, username, credential, agent):
    from authentik.core.models import AuthenticatedSession, Session
    from authentik.core.sessions import SessionStore
    from authentik.events.models import Event
    from authentik.stages.authenticator_validate.stage import PLAN_CONTEXT_DEVICE_CHALLENGES
    from authentik.stages.authenticator_webauthn.models import WebAuthnDevice
    from authentik.stages.authenticator_webauthn.stage import PLAN_CONTEXT_WEBAUTHN_CHALLENGE

    device = WebAuthnDevice.objects.get(user__username=username, credential_id=credential)
    session = SessionStore().decode(Session.objects.get(session_key=key).session_data)
    plan = session.get("authentik/flows/plan")
    context = plan.context if plan else {}
    challenge = context.get(PLAN_CONTEXT_WEBAUTHN_CHALLENGE)
    return {
        "pending_user": getattr(context.get("pending_user"), "username", None),
        "authenticated": AuthenticatedSession.objects.filter(session_id=key, user_id=device.user_id).exists(),
        "sign_count": device.sign_count,
        "used": device.last_used is not None,
        "plan_challenge": b64(challenge) if isinstance(challenge, bytes) else None,
        "device_challenges": context.get(PLAN_CONTEXT_DEVICE_CHALLENGES),
        "plan_devices": [[item._meta.app_label, item.pk]
                         for item in context.get("auth_method_args", {}).get("mfa_devices", [])],
        "login_events": [
            [event.user.get("username"), [[item["app"], item["pk"]]
                                          for item in event.context.get("auth_method_args", {}).get("mfa_devices", [])]]
            for event in Event.objects.filter(action="login", context__http_request__user_agent=agent)
        ],
    }


def shell(stack, function, *args):
    program = ("import json, sys\nfrom base64 import urlsafe_b64encode\n" + inspect.getsource(b64)
               + inspect.getsource(function) + f"\nprint('[mfa-webauthn] ' + json.dumps({function.__name__}(*json.load(sys.stdin))))")
    command = ["python", "-c", program] if function in (fixture_key, assertion) else [
        "python", "-m", "manage", "shell", "-c", program,
    ]
    result = subprocess.run(
        ["docker", "exec", "-i", f"{os.environ['API_PROJECT']}-{stack}-1", *command],
        input=json.dumps(args), capture_output=True, text=True, timeout=90, check=False,
    )
    lines = [line.removeprefix("[mfa-webauthn] ") for line in result.stdout.splitlines()
             if line.startswith("[mfa-webauthn] ")]
    if result.returncode or len(lines) != 1:
        errors = result.stderr.strip().splitlines()
        hint = errors[-1].split(":", 1)[0] if errors else "missing fixture output"
        raise RuntimeError(f"{stack} {function.__name__} failed ({hint})")
    return json.loads(lines[0])


def sign_in(stack, port, device_pk, credential, private_value, agent, send, session_key):
    jar, results, routes = {}, [], []
    expected_device = [[DEVICE_APP, device_pk]]
    webauthn = None
    for step, submission, status in STEPS:
        if step == "assertion POST":
            submission = {"component": COMPONENT, "webauthn": webauthn}
        host = f"{RP_ID}:80" if step == "validation GET" else RP_ID
        forwarded_host = host if step == "validation GET" else None
        answer, route = send(
            port, jar, PATH, "8.8.4.60", submission=submission, agent=agent, host=host, forwarded_host=forwarded_host,
        )
        routes.append(route)
        assert answer["status"] == status, f"{stack} {step} returned {answer['status']}, expected {status}"
        state = None
        if step in ("validation GET", "assertion POST", "login GET"):
            state = shell(stack, django_state, session_key(jar["authentik_session"]), USER, credential, agent)
        if step == "validation GET":
            body = answer["body"]
            assert body["component"] == COMPONENT, f"{stack} no validation challenge"
            assert len(body["device_challenges"]) == 1, f"{stack} expected one device challenge"
            challenged = body["device_challenges"][0]
            assert (challenged["device_class"], challenged["device_uid"]) == ("webauthn", str(device_pk)), (
                f"{stack} challenged the wrong device")
            options = challenged["challenge"]
            assert options["rpId"] == RP_ID, f"{stack} wrong RP ID"
            assert options["allowCredentials"] == [{"id": credential, "type": "public-key"}], (
                f"{stack} wrong allowed credential")
            challenge = options["challenge"]
            assert challenge and state["plan_challenge"] == challenge, f"{stack} challenge bytes missing from plan"
            assert state["device_challenges"] == body["device_challenges"], f"{stack} device challenge missing from plan"
            assert state["pending_user"] == USER and not state["authenticated"], f"{stack} wrong pending user"
            assert state["sign_count"] == 0 and not state["used"], f"{stack} device already used before assertion"
            webauthn = shell(stack, assertion, private_value, credential, RP_ID, challenge)
            options["challenge"] = "<challenge>"
        elif step == "assertion POST":
            assert state["sign_count"] == 1 and state["used"], f"{stack} assertion did not update the device"
            assert state["plan_devices"] == expected_device, f"{stack} plan did not record the verified device"
        elif step == "login GET":
            body = answer["body"]
            assert body["component"] == "xak-flow-redirect" and body["final_redirect"] and body["to"] == "/", (
                f"{stack} login did not finish")
            assert state["authenticated"], f"{stack} login did not authenticate the fixture user"
            assert state["sign_count"] == 1 and state["used"], f"{stack} login changed the device state"
            assert state["login_events"] == [[USER, expected_device]], f"{stack} login event omitted the verified device"
        if state is not None:
            if state["plan_challenge"] is not None:
                state["plan_challenge"] = "<challenge>"
            for item in state["device_challenges"] or []:
                item["challenge"]["challenge"] = "<challenge>"
        results.append({"step": step, "answer": answer, "state": state})
    return results, routes


def compare_webauthn(report, stacks, send, session_key, *, require_rust):
    private_value, public_key = shell("ref", fixture_key)
    credential = b64(CREDENTIAL)
    agent = f"authentik-webauthn-fixture-{token_hex(8)}"
    runs = {}
    for stack, port in stacks.items():
        device_pk = shell(stack, django_prepare, USER, PASSWORD, credential, public_key, RP_ID)
        runs[stack] = sign_in(stack, int(os.environ[port]), device_pk, credential, private_value, agent, send, session_key)
    ref, ref2, cand = (runs[stack][0] for stack in ("ref", "ref2", "cand"))
    differences = {
        label: [f"{a['step']} / {part}" for a, b in zip(left, right, strict=True)
                for part in ("answer", "state") if a[part] != b[part]]
        for label, left, right in (("references", ref, ref2), ("candidate", ref, cand))
    }
    routes = {stack: dict(zip((step for step, _, _ in STEPS), run[1], strict=True)) for stack, run in runs.items()}
    candidate_routes = routes["cand"]
    require_assertion = require_rust and os.environ.get("EXECUTOR_REQUIRE_WEBAUTHN_ASSERTION") == "1"
    assertion_route = "flow_executor" if require_assertion else None
    native_challenge = candidate_routes["validation GET"] == "flow_executor"
    completion_routes_match = candidate_routes["assertion POST"] == assertion_route and candidate_routes["login GET"] is None
    routes_as_expected = native_challenge and completion_routes_match
    report["cases"].append({
        "case": "a signed WebAuthn login", "references_equal": not differences["references"],
        "candidate_equal": not differences["candidate"], "differences": differences,
        "routes": routes, "candidate_rust_routes": runs["cand"][1], "routes_as_expected": routes_as_expected,
        "native_assertion_required": require_assertion,
        "first_difference": next(([a, b] for a, b in zip(ref, cand, strict=True) if a != b), None),
    })
    return not any(differences.values()) and completion_routes_match and (native_challenge or not require_rust)
