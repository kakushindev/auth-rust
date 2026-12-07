"""Semantic pickle comparison for locally generated executor test data."""

import json
import pickle
import sys
from datetime import date, datetime, timedelta
from operator import attrgetter
from uuid import UUID

from django.contrib.auth.models import AnonymousUser
from django.core.cache import cache
from django.db.models.fields.files import FieldFile
from django.http import QueryDict
from django.utils.timezone import now

from authentik.core.models import AuthenticatedSession, Session
from authentik.flows.markers import ReevaluateMarker, StageMarker
from authentik.flows.models import Flow, FlowStageBinding, Stage
from authentik.flows.planner import FlowPlan, cache_key
from authentik.flows.views.executor import SESSION_KEY_PLAN


RESUME_SENTINEL = "executor_fixture_resumed"


def model_fields(instance, normalize):
    return {
        "class": instance._meta.label,
        "fields": {
            field.attname: normalize(getattr(instance, field.attname))
            for field in instance._meta.concrete_fields
        },
    }


def normalize_value(value, stage_for):
    def recurse(item):
        return normalize_value(item, stage_for)

    if isinstance(value, FlowPlan):
        return normalize_plan(value, stage_for)
    if isinstance(value, QueryDict):
        return {
            "type": "QueryDict", "encoding": value.encoding, "mutable": value._mutable,
            "values": [[key, items] for key, items in value.lists()],
        }
    if isinstance(value, (Flow, Stage, FlowStageBinding)):
        return model_fields(value, recurse)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, UUID):
        return {"type": "UUID", "hex": value.hex}
    if isinstance(value, FieldFile):
        return {"type": "FieldFile", "name": value.name}
    if isinstance(value, (datetime, date)):
        return {"type": type(value).__name__, "value": value.isoformat()}
    if isinstance(value, timedelta):
        return {"type": "timedelta", "value": [value.days, value.seconds, value.microseconds]}
    if isinstance(value, dict):
        return {"type": "dict", "values": normalize_mapping(value, recurse)}
    if isinstance(value, list):
        return [recurse(item) for item in value]
    if isinstance(value, tuple):
        return {"type": "tuple", "values": [recurse(item) for item in value]}
    raise ValueError(f"unsupported executor fixture value {type(value).__name__}")


def normalize_mapping(value, normalize):
    if not all(isinstance(key, str) for key in value):
        raise ValueError("expected string keys in executor fixture")
    return {key: normalize(item) for key, item in value.items()}


def normalize_plan(plan, stage_for=attrgetter("stage")):
    if type(plan) is not FlowPlan or not isinstance(plan.context, dict):
        raise ValueError("expected a FlowPlan with a context dictionary")
    entries = []
    for binding, marker in zip(plan.bindings, plan.markers, strict=True):
        if not isinstance(binding, FlowStageBinding):
            raise ValueError("unexpected flow binding")
        stage = stage_for(binding)
        if not isinstance(stage, Stage):
            raise ValueError("unexpected flow stage")
        if type(marker) is StageMarker:
            mark = {"class": "StageMarker"}
        elif type(marker) is ReevaluateMarker and isinstance(marker.binding, FlowStageBinding):
            mark = {"class": "ReevaluateMarker", "binding": marker.binding.pk.hex}
        else:
            raise ValueError("unsupported flow marker")
        entries.append({
            "binding": normalize_value(binding, stage_for),
            "stage": normalize_value(stage, stage_for),
            "marker": mark,
        })
    return {"flow_pk": plan.flow_pk, "entries": entries, "context": normalize_value(plan.context, stage_for)}


def normalize_session(raw, stage_for=attrgetter("stage")):
    # Only blobs created by the disposable fixture stacks reach this oracle.
    values = pickle.loads(raw)  # noqa: S301
    if type(values) is not dict:
        raise ValueError("expected a session dictionary")
    return normalize_mapping(values, lambda value: normalize_value(value, stage_for))


def probe(action):
    """Django shell entry point for the dedicated executor differential."""
    flow = Flow.objects.get(slug="default-authentication-flow")
    key = cache_key(flow, AnonymousUser())
    if action == "prepare":
        cache.delete(key)
        result = {"flow_pk": flow.pk.hex, "cache_empty": cache.get(key) is None}
    elif action in {"seed-resume", "inspect"}:
        session_id = json.load(sys.stdin)
        session = Session.objects.get(session_key=session_id)
        if action == "seed-resume":
            values = pickle.loads(session.session_data)  # noqa: S301
            values[SESSION_KEY_PLAN].context[RESUME_SENTINEL] = True
            Session.objects.filter(session_key=session_id).update(session_data=pickle.dumps(values, protocol=5))
            result = {"seeded": True}
        else:
            normalized = normalize_session(session.session_data)
            values = pickle.loads(session.session_data)  # noqa: S301
            for binding in values[SESSION_KEY_PLAN].bindings:
                binding._state.fields_cache.clear()
            uncached = normalize_session(pickle.dumps(values, protocol=5))
            plan = cache.get(key)
            result = {
                "session": normalized,
                "stage_cache_independent": normalized == uncached,
                "expires_in_future": session.expires > now(),
                "authenticated": AuthenticatedSession.objects.filter(session_id=session_id).exists(),
                "user_agent": session.last_user_agent,
                "client_ip": session.last_ip,
                "cache": normalize_plan(plan) if plan is not None else None,
            }
    else:
        raise ValueError("unknown executor probe action")
    print("[executor-probe] " + json.dumps(result, allow_nan=False, sort_keys=True))
