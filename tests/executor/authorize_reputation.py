"""Authorization checks an application's reputation policy on each request."""

import inspect
import json
import os
import subprocess


def django_policy():
    import json
    import sys

    from django.core.cache import cache
    from django.db.models import Sum

    from authentik.core.models import AuthenticatedSession
    from authentik.policies.models import PolicyBinding
    from authentik.policies.reputation.models import Reputation, ReputationPolicy
    from authentik.providers.oauth2.models import OAuth2Provider

    key, client_id, ip, total = json.load(sys.stdin)
    user = AuthenticatedSession.objects.get(session_id=key).user
    app = OAuth2Provider.objects.get(client_id=client_id).application
    policy, _ = ReputationPolicy.objects.get_or_create(
        name="p3-authorize-reputation",
        defaults={"check_ip": True, "check_username": False, "threshold": -1, "execution_logging": False},
    )
    binding, _ = PolicyBinding.objects.get_or_create(target=app, policy=policy, order=0)
    identifier = "p3-authorize-reputation-fixture"
    others = Reputation.objects.filter(ip=ip).exclude(identifier=identifier)
    other_score = others.aggregate(score=Sum("score"))["score"] or 0
    Reputation.objects.update_or_create(
        ip=ip, identifier=identifier, defaults={"score": total - other_score},
    )
    cached = cache.get(f"goauthentik.io/policies/{binding.pk.hex}__{key}#{user.pk}")
    result = None if cached is None else [cached.passing, cached.source_binding.pk == binding.pk]
    print("[authorize-reputation] " + json.dumps(result))


def configure(stack, key, client_id, ip, total):
    container = f"{os.environ['API_PROJECT']}-{stack}-1"
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_policy) + "\ndjango_policy()"],
        input=json.dumps([key, client_id, ip, total]), capture_output=True, text=True, timeout=90, check=False,
    )
    prefix = "[authorize-reputation] "
    lines = [line.removeprefix(prefix) for line in result.stdout.splitlines() if line.startswith(prefix)]
    if result.returncode or len(lines) != 1:
        raise RuntimeError(f"{stack} could not prepare the reputation fixture")
    return json.loads(lines[0])


def exercise(stack, port, cookie, key, authorize_fixture):
    snapshot = authorize_fixture["snapshot"]
    send = authorize_fixture["authorize"]
    client_id = authorize_fixture["CLIENT_ID"]
    before = snapshot(stack, key)
    ip = before["session"]["last_ip"]
    assert configure(stack, key, client_id, ip, -1) is None, f"{stack} policy already cached"

    accepted, cookie = send(port, cookie, ip, {"scope": "openid"})
    state = snapshot(stack, key)
    new_codes = state["codes"][len(before["codes"]):]
    new_events = state["events"][len(before["events"]):]
    assert accepted["status"] == 302 and len(new_codes) == len(new_events) == 1, (
        f"{stack} did not grant the reputation policy at its threshold"
    )
    code = new_codes[0]
    callback = authorize_fixture["masked_location"](accepted, code["code"])
    assert new_events[0]["request_id"] == accepted["request_id"]
    assert configure(stack, key, client_id, ip, 0) == [True, True], f"{stack} did not cache the passing result"

    refused, _ = send(port, cookie, ip, {"scope": "openid"})
    after = snapshot(stack, key)
    assert not refused["location"] and after["codes"] == state["codes"] and after["events"] == state["events"], (
        f"{stack} issued another code after the reputation policy denied the request"
    )
    assert configure(stack, key, client_id, ip, 0) == [False, True], f"{stack} kept the stale passing policy"
    return ({
        "granted": accepted["status"], "callback": callback, "scope": code["scope"],
        "refused": refused["status"], "headers": refused["headers"],
    }, accepted["rust"], refused["rust"])


def compare_reputation(report, stacks, cookie, key, authorize_fixture, *, require_rust):
    runs = {
        stack: exercise(stack, int(os.environ[port]), cookie, key, authorize_fixture)
        for stack, port in stacks.items()
    }
    ref, ref2, cand = (runs[stack][0] for stack in ("ref", "ref2", "cand"))
    allowed, denied = runs["cand"][1:]
    report["cases"].append({
        "case": "application reputation policy grants then denies",
        "references_equal": ref == ref2, "candidate_equal": ref == cand,
        "candidate_rust_route": allowed, "denied_rust_route": denied,
        "native_authorize_required": require_rust,
        "differences": authorize_fixture["changed_paths"](ref, cand),
    })
    return ref == ref2 == cand and denied is None and (not require_rust or allowed == "oauth2_authorize")
