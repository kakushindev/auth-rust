"""Check the executor oracle inside the Django fixture image."""

import pickle
from copy import deepcopy
from uuid import UUID

from django.http import QueryDict

from authentik.flows.markers import ReevaluateMarker, StageMarker
from authentik.flows.models import FlowStageBinding
from authentik.flows.planner import FlowPlan
from authentik.flows.views.executor import SESSION_KEY_GET, SESSION_KEY_HISTORY, SESSION_KEY_PLAN
from authentik.stages.identification.models import IdentificationStage
from authentik.stages.password.models import PasswordStage

from normalize import normalize_session


def run_self_test():
    flow_id = UUID(int=1)
    first = IdentificationStage(stage_uuid=UUID(int=10), stage_ptr_id=UUID(int=10), name="fixture-first")
    second = IdentificationStage(stage_uuid=UUID(int=11), stage_ptr_id=UUID(int=11), name="fixture-second")
    bindings = [
        FlowStageBinding(fsb_uuid=UUID(int=2), target_id=flow_id, stage=first, order=10),
        FlowStageBinding(fsb_uuid=UUID(int=3), target_id=flow_id, stage=second, order=20),
    ]
    plan = FlowPlan(flow_pk=flow_id.hex, context={"is_sso": False})
    plan.append(bindings[0])
    plan.append(bindings[1], ReevaluateMarker(binding=bindings[1]))
    session = {
        SESSION_KEY_PLAN: plan,
        SESSION_KEY_GET: QueryDict("next=%2F&choice=a&choice=b"),
        SESSION_KEY_HISTORY: [],
    }
    stages = {first.pk: first, second.pk: second}

    def cached_or_lookup(binding):
        if "stage" in binding._state.fields_cache:
            return binding._state.fields_cache["stage"]
        return stages[binding.stage_id]

    def state(session):
        return normalize_session(pickle.dumps(session, protocol=5), cached_or_lookup)

    expected = state(session)
    assert expected[SESSION_KEY_PLAN]["entries"][0]["stage"]["class"] == (
        "authentik_stages_identification.IdentificationStage"
    )
    without_cache = pickle.loads(pickle.dumps(session, protocol=5))
    for binding in without_cache[SESSION_KEY_PLAN].bindings:
        binding._state.fields_cache.clear()
    assert state(without_cache) == expected, "lazy relation cache changed normalized plan"

    def replace_cache_field(candidate):
        candidate[SESSION_KEY_PLAN].bindings[0].stage.name = "changed stage field"

    def reverse_bindings(candidate):
        candidate[SESSION_KEY_PLAN].bindings.reverse()
        candidate[SESSION_KEY_PLAN].markers.reverse()

    def marker_binding(candidate):
        changed = candidate[SESSION_KEY_PLAN]
        changed.markers[1].binding = changed.bindings[0]

    def stage_class(candidate):
        binding = candidate[SESSION_KEY_PLAN].bindings[0]
        binding.stage = PasswordStage(stage_uuid=UUID(int=10), stage_ptr_id=UUID(int=10))

    mutations = {
        "flow id": lambda x: setattr(x[SESSION_KEY_PLAN], "flow_pk", UUID(int=6).hex),
        "binding order": reverse_bindings,
        "binding identity": lambda x: setattr(x[SESSION_KEY_PLAN].bindings[0], "fsb_uuid", UUID(int=7)),
        "stage field": replace_cache_field,
        "stage class": stage_class,
        "marker class": lambda x: x[SESSION_KEY_PLAN].markers.__setitem__(1, StageMarker()),
        "marker binding": marker_binding,
        "plan context": lambda x: x[SESSION_KEY_PLAN].context.update(is_sso=True),
        "query strings": lambda x: x.update({SESSION_KEY_GET: QueryDict("next=%2F&choice=b")}),
        "history": lambda x: x[SESSION_KEY_HISTORY].append(deepcopy(plan)),
    }
    for label, mutate in mutations.items():
        candidate = pickle.loads(pickle.dumps(session, protocol=5))
        mutate(candidate)
        actual = state(candidate)
        if label == "stage class":
            assert actual[SESSION_KEY_PLAN]["entries"][0]["stage"]["class"] == (
                "authentik_stages_password.PasswordStage"
            )
        assert actual != expected, f"normalizer missed {label}"
    return len(mutations)
