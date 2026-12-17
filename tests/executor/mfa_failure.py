"""Ordinary retry after an incorrect code on the default validation stage."""

import os
from urllib.parse import quote, urlencode


def django_reputation():
    import json
    import sys

    from django.db.models import Sum

    from authentik.policies.reputation.models import Reputation

    username, address = json.load(sys.stdin)
    value = Reputation.objects.filter(identifier=username, ip=address).aggregate(total=Sum("score"))["total"]
    print("[mfa-login] " + json.dumps(value or 0))


def exercise(stack, port, send, session_key, mfa):
    username, password, codes = (mfa[name] for name in ("USER", "PASSWORD", "RECOVERY_CODES"))
    shell = mfa["shell"]
    shell(stack, mfa["django_prepare"], [username, password, mfa["KEY"], codes])
    address, agent = "192.0.2.91", "authentik-mfa-retry-fixture"
    path = "/api/v3/flows/executor/default-authentication-flow/?query=" + quote(urlencode({"next": "/"}), safe="")
    jar = {}
    for submission, status in (
        (None, 200),
        ({"component": "ak-stage-identification", "uid_field": username}, 302),
        (None, 200),
        ({"component": "ak-stage-password", "password": password}, 302),
        (None, 200),
    ):
        response, _ = send(port, jar, path, address, submission=submission, agent=agent)
        assert response["status"] == status, f"{stack} could not reach MFA"
    key = session_key(jar["authentik_session"])
    before = shell(stack, mfa["django_state"], [key, username, agent, codes])
    score = shell(stack, django_reputation, [username, address])
    response, route = send(
        port, jar, path, address, agent=agent,
        submission={"component": "ak-stage-authenticator-validate", "code": "fixture-mfa-mismatch"},
    )
    assert session_key(jar["authentik_session"]) == key, f"{stack} replaced the retrying session"
    after = shell(stack, mfa["django_state"], [key, username, agent, codes])
    change = shell(stack, django_reputation, [username, address]) - score
    events = after.pop("events")[len(before.pop("events")):]
    after["device"]["throttling"][1] = after["device"]["throttling"][1] is not None
    before["device"]["throttling"][1] = before["device"]["throttling"][1] is not None

    assert response["status"] == 200, f"{stack} did not return the retry challenge"
    body = response["body"]
    assert body["component"] == "ak-stage-authenticator-validate" and body["response_errors"]["code"], (
        f"{stack} did not report the invalid code on the MFA challenge"
    )
    assert not after["session"]["authenticated"] and before["session"] == after["session"], (
        f"{stack} changed the suspended MFA plan"
    )
    for name in ("device", "static_device"):
        expected = {**before[name], "throttling": [1, True]}
        assert after[name] == expected, f"{stack} wrote unexpected {name} state"
    assert [event[0] for event in events] == ["model_updated", "model_updated", "login_failed"], (
        f"{stack} wrote unexpected MFA events"
    )
    # The login_failed receiver and challenge_invalid both charge the attempt.
    assert change == -2, f"{stack} reputation delta was {change}, expected -2"
    return {"response": response, "session": after["session"], "devices": [after["static_device"], after["device"]],
            "events": events, "reputation_delta": change}, route


def compare_wrong_code(report, stacks, send, session_key, mfa, *, require_rust):
    runs = {stack: exercise(stack, int(os.environ[port]), send, session_key, mfa) for stack, port in stacks.items()}
    ref, ref2, cand = (runs[stack][0] for stack in ("ref", "ref2", "cand"))
    candidate_route = runs["cand"][1]
    differences = [key for key in ref if cand[key] != ref[key]]
    report["cases"].append({"case": "a wrong MFA code with both devices", "references_equal": ref == ref2,
                            "candidate_equal": not differences, "candidate_rust_route": candidate_route,
                            "differences": differences})
    return ref == ref2 == cand and (not require_rust or candidate_route == "flow_executor")
