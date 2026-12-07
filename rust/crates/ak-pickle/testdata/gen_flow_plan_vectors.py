r"""Regenerate the protocol 5 FlowPlan vectors from the 2026.2.7 reference image.

Run from rust/crates/ak-pickle/testdata with the reference image already local.

    docker run --rm -i --pull=never --no-healthcheck --network none --read-only \
        --entrypoint /usr/bin/env \
        ghcr.io/goauthentik/server@sha256:da7024c4a7136b2f0fbbae3740c5ed54633edb393b10dc4fae2cdc056b8f70a8 \
        -i TMPDIR=/dev/shm /ak-root/.venv/bin/python -IB - \
        < gen_flow_plan_vectors.py > flow_plan_vectors.json

The hex values are pickles of the plan itself, as used inside the session dict
and before the cache's base64 encoding. The binding has synthetic UUIDs and
the state of an instance loaded from a row, with uncached foreign keys.
"""

import json
import pickle
import platform
import sys
from contextlib import redirect_stdout
from importlib import import_module
from unittest.mock import patch
from uuid import UUID

import django
from django.apps import AppConfig
from django.conf import settings
from django.db import DEFAULT_DB_ALIAS
from django.db.backends.base.base import BaseDatabaseWrapper


def setup_django():
    # The server image has /authentik. Isolated Python omits / from sys.path.
    sys.path.insert(0, "/")
    app_names = (
        "blueprints",
        "tenants",
        "admin.files",
        "policies",
        "rbac",
        "core",
        "events",
        "crypto",
        "brands",
        "outposts",
        "flows",
        "stages.email",
        "tasks",
        "tasks.schedules",
    )
    configs = []
    for suffix in app_names:
        name = f"authentik.{suffix}"
        # Register the real models under their app labels without server ready hooks.
        config = AppConfig(name, import_module(name))
        config.label = name.replace(".", "_")
        configs.append(config)

    settings.configure(
        SECRET_KEY="synthetic-flow-plan-fixture",
        USE_I18N=False,
        AUTH_USER_MODEL="authentik_core.User",
        GUARDIAN_GROUP_MODEL="authentik_core.Group",
        GUARDIAN_ROLE_MODEL="authentik_rbac.Role",
        TENANT_MODEL="authentik_tenants.Tenant",
        TENANT_DOMAIN_MODEL="authentik_tenants.Domain",
        PUBLIC_SCHEMA_NAME="public",
        DRAMATIQ={"task_model": "authentik_tasks.Task"},
        DATABASES={DEFAULT_DB_ALIAS: {"ENGINE": "psqlextra.backend"}},
        INSTALLED_APPS=[
            "django.contrib.auth",
            "django.contrib.contenttypes",
            "django.contrib.sessions",
            "guardian",
            "pgtrigger",
            *configs,
        ],
    )
    django.setup()


def generate_vectors():
    from authentik.flows.markers import StageMarker
    from authentik.flows.models import FlowStageBinding
    from authentik.flows.planner import FlowPlan

    flow_id = UUID(int=1)
    row = {
        # The parent columns have equal values and separate UUID instances.
        "pbm_uuid": UUID(int=2),
        "policy_engine_mode": "all",
        "policybindingmodel_ptr_id": UUID(int=2),
        "fsb_uuid": UUID(int=3),
        "target_id": flow_id,
        "stage_id": UUID(int=4),
        "evaluate_on_plan": False,
        "re_evaluate_policies": False,
        "invalid_response_action": "retry",
        "order": 10,
    }
    field_names = [field.attname for field in FlowStageBinding._meta.concrete_fields]
    binding = FlowStageBinding.from_db(
        DEFAULT_DB_ALIAS, field_names, [row[name] for name in field_names]
    )

    empty = FlowPlan(flow_pk=flow_id.hex)
    ordinary = FlowPlan(flow_pk=flow_id.hex)
    ordinary.append(binding, StageMarker())

    fields = []
    for name in field_names:
        value = getattr(binding, name)
        fields.append([name, value.hex if isinstance(value, UUID) else value])

    return {
        "empty": pickle.dumps(empty, protocol=5).hex(),
        "ordinary": pickle.dumps(ordinary, protocol=5).hex(),
        "flow_pk": flow_id.hex,
        "binding_fields": fields,
        "django_version": django.get_version(),
        "python_version": platform.python_version(),
    }


if __name__ == "__main__":
    # Keep import-time logs out of the JSON and fail before any database I/O.
    with redirect_stdout(sys.stderr), patch.object(
        BaseDatabaseWrapper, "ensure_connection", side_effect=AssertionError("database unavailable")
    ):
        setup_django()
        vectors = generate_vectors()
    print(json.dumps(vectors, indent=2))
