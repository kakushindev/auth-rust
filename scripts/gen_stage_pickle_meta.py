r"""Emit the default authentication flow's Django model metadata as JSON.

From the repository root, with the 2026.2.7 reference image already local:

    docker run --rm -i --pull=never --no-healthcheck --network none --read-only \
        --entrypoint /usr/bin/env \
        ghcr.io/goauthentik/server@sha256:da7024c4a7136b2f0fbbae3740c5ed54633edb393b10dc4fae2cdc056b8f70a8 \
        -i TMPDIR=/dev/shm DJANGO_SETTINGS_MODULE=authentik.root.settings \
        AUTHENTIK_SECRET_KEY=synthetic-flow-pickle-metadata /ak-root/.venv/bin/python -IB - \
        < scripts/gen_stage_pickle_meta.py > /tmp/flow_pickle_metadata.json

Use the resulting JSON to update rust/crates/ak-api/src/views/flow_pickle_metadata.json.
The field pairs are (attname, Django internal type) in concrete field order.
"""

import json
import sys
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import django
from django.apps import apps
from django.db.backends.base.base import BaseDatabaseWrapper
from yaml import load

BLUEPRINT = Path("/blueprints/default/flow-default-authentication-flow.yaml")
FLOW_SLUG = "default-authentication-flow"


def blueprint_stages(flow, binding, stage):
    from authentik.blueprints.v1.common import BlueprintLoader

    # Parse the blueprint's tags without resolving them against the database.
    with BLUEPRINT.open(encoding="utf-8") as source:
        entries = load(source, Loader=BlueprintLoader)["entries"]
    entries_by_id = {entry["id"]: entry for entry in entries if "id" in entry}
    flow_id = next(
        entry["id"]
        for entry in entries
        if entry["model"] == flow._meta.label_lower and entry["identifiers"]["slug"] == FLOW_SLUG
    )
    stages = []
    for entry in entries:
        if entry["model"] != binding._meta.label_lower:
            continue
        identifiers = entry["identifiers"]
        if identifiers["target"].id_from != flow_id:
            continue
        model = apps.get_model(entries_by_id[identifiers["stage"].id_from]["model"])
        if model is stage or not issubclass(model, stage):
            raise ValueError(f"{model._meta.label} is not a stage subclass")
        stages.append((identifiers["order"], model))
    if not stages:
        raise ValueError(f"{BLUEPRINT} defines no bindings for {FLOW_SLUG}")
    return sorted(stages, key=lambda pair: pair[0])


def add_model(out, model):
    opts = model._meta
    if opts.label in out:
        return
    out[opts.label] = {
        "app_label": opts.app_label,
        "object_name": opts.object_name,
        "concrete_fields": [
            (field.attname, field.get_internal_type()) for field in opts.concrete_fields
        ],
        "local_concrete_fields": [field.attname for field in opts.local_concrete_fields],
        "parent_links": {
            parent._meta.label: link.attname for parent, link in opts.parents.items()
        },
    }
    for parent in opts.parents:
        add_model(out, parent)


def generate_metadata():
    from authentik import VERSION
    from authentik.flows.models import Flow, FlowStageBinding, Stage

    stages = blueprint_stages(Flow, FlowStageBinding, Stage)
    models = {}
    for model in (Flow, FlowStageBinding, *(model for _, model in stages)):
        add_model(models, model)

    return {
        "authentik_version": VERSION,
        "django_version": django.get_version(),
        "blueprint": str(BLUEPRINT.relative_to("/")),
        "stage_bindings": [
            {"order": order, "model": model._meta.label} for order, model in stages
        ],
        "models": models,
    }


if __name__ == "__main__":
    # Isolated Python omits the image root, which contains /authentik.
    sys.path.insert(0, "/")
    with redirect_stdout(sys.stderr), patch.object(
        BaseDatabaseWrapper, "ensure_connection", side_effect=AssertionError("database unavailable")
    ):
        django.setup()
        metadata = generate_metadata()
    print(json.dumps(metadata, indent=2, sort_keys=True))
