"""Compare ordinary local logout in the default invalidation flow."""

import inspect
import json
import os
import subprocess
from pathlib import Path


SLUG = "default-invalidation-flow"
USER = "m8-sess-plain"
USER_AGENT = "authentik-executor-fixture"


def django_state():
    import json
    import sys

    from django.core.cache import cache

    from authentik.core.models import AuthenticatedSession, Session, User
    from authentik.events.models import Event, EventAction
    from authentik.flows.models import Flow
    from authentik.flows.planner import cache_key
    from authentik.outposts.models import Outpost
    from authentik.tasks.models import Task

    key, slug, username, agent, prepare = json.load(sys.stdin)
    flow = Flow.objects.get(slug=slug)
    user = User.objects.get(username=username)
    planner_key = cache_key(flow, user)
    if prepare:
        cache.delete(planner_key)
    plan = cache.get(planner_key)
    events = list(Event.objects.filter(
        action=EventAction.LOGOUT, user__username=username,
        context__http_request__path=f"/api/v3/flows/executor/{slug}/",
        context__http_request__user_agent=agent,
    ).order_by("created").values("action", "app", "client_ip", "context"))
    for row in events:
        request_id = row["context"]["http_request"].pop("request_id", None)
        if not request_id:
            raise ValueError("logout event has no request identifier")
    print("[invalidation-fixture] " + json.dumps({
        "session_exists": Session.objects.filter(session_key=key).exists(),
        "authenticated_session_exists": AuthenticatedSession.objects.filter(session_id=key, user=user).exists(),
        "bindings": [binding.stage._meta.label for binding in plan.bindings] if plan else None,
        "logout_events": events,
        "outposts_configured": Outpost.objects.exists(),
        "outpost_end_tasks": Task.objects.filter(actor_name="authentik.outposts.tasks.outpost_session_end").count(),
    }))


def snapshot(stack, key, *, prepare=False):
    container = f"{os.environ['API_PROJECT']}-{stack}-1"
    result = subprocess.run(
        ["docker", "exec", "-i", container, "python", "-m", "manage", "shell", "-c",
         inspect.getsource(django_state) + "\ndjango_state()"],
        input=json.dumps([key, SLUG, USER, USER_AGENT, prepare]), capture_output=True,
        text=True, timeout=60, check=False,
    )
    prefix = "[invalidation-fixture] "
    lines = [line.removeprefix(prefix) for line in result.stdout.splitlines() if line.startswith(prefix)]
    if result.returncode or len(lines) != 1:
        raise RuntimeError(f"{stack} could not inspect the invalidation fixture")
    return json.loads(lines[0])


def compare_invalidation(report, stacks, request_challenge, session_key, comparable, *, require_rust):
    # This cookie is created by the API harness for a disposable synthetic user.
    cookie = json.loads(Path(os.environ["API_SESSIONS"]).read_text())["session-plain"]
    key = session_key(cookie)
    results = {}
    routes = {}
    for stack, port in stacks.items():
        before = snapshot(stack, key, prepare=True)
        assert before["session_exists"] and before["authenticated_session_exists"], f"{stack} lacks the fixture session"
        assert before["bindings"] is None, f"{stack} invalidation planner cache was already warm"
        response, updated_cookie = request_challenge(int(os.environ[port]), "/", cookie, flow_slug=SLUG)
        assert response["status"] == 200 and isinstance(response["body"], dict), f"{stack} unexpected logout response"
        assert response["body"]["component"] == "xak-flow-redirect" and response["body"]["final_redirect"], (
            f"{stack} invalidation flow did not finish"
        )
        attributes = response["cookie_attributes"]
        assert not updated_cookie and attributes and attributes["max-age"] == "0", f"{stack} did not clear the cookie"
        after = snapshot(stack, key)
        assert not after["session_exists"] and not after["authenticated_session_exists"], f"{stack} retained the session"
        assert after["bindings"] == ["authentik_stages_user_logout.UserLogoutStage"], f"{stack} unexpected cached logout plan"
        events = after["logout_events"][len(before["logout_events"]):]
        assert len(events) == 1, f"{stack} did not emit exactly one logout event"
        task_delta = after["outpost_end_tasks"] - before["outpost_end_tasks"]
        assert task_delta == int(before["outposts_configured"]), f"{stack} unexpected outpost session end tasks"
        results[stack] = comparable({"response": response, "state": {
            "event": events[0], "bindings": after["bindings"], "outpost_end_tasks": task_delta,
        }})
        routes[stack] = response["rust"]
    reference_equal = results["ref"] == results["ref2"]
    candidate_equal = results["ref"] == results["cand"]
    report["cases"].append({"case": "local logout through the default invalidation flow",
                            "references_equal": reference_equal, "candidate_equal": candidate_equal,
                            "candidate_rust_route": routes["cand"], "native_logout_required": require_rust})
    return reference_equal and candidate_equal and (not require_rust or routes["cand"] == "flow_invalidation")
