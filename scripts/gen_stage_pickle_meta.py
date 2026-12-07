import json
from authentik.flows.models import Stage, FlowStageBinding, Flow
from authentik.lib.utils.reflection import all_subclasses
out = {}
def meta(model):
    return [(f.attname, f.get_internal_type()) for f in model._meta.concrete_fields]
subs = Stage.objects.get_queryset()._get_subclasses_recurse(Stage)
out["stage_subclasses"] = subs
for name in ["FlowStageBinding", "Flow"]:
    m = {"FlowStageBinding": FlowStageBinding, "Flow": Flow}[name]
    out[name] = meta(m)
for s in Stage.__subclasses__():
    pass
from django.apps import apps
for path in subs:
    model = Stage
    for part in path.split("__"):
        model = getattr(model, part).related.related_model
    out[f"{model._meta.app_label}.{model.__name__}"] = {"accessor": path, "fields": meta(model), "local": [f.attname for f in model._meta.local_concrete_fields]}
print(json.dumps(out))
