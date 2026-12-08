# P5 worker differential (differential.py): run with `manage shell` on
# every stack before capture.sql; prints `[worker-prepare] ok`.
#
# The fixture's brands m4.example.test and m7-full.test hold integers
# beyond 64 bits, so the Python servers' brands API answers Go's brand
# watcher with a 500, and each 500 is a `system_exception` event whose
# notification tasks only ref and ref2 get (the Rust API serves it). Their
# attributes are emptied, and the events those 500s already left are
# deleted with their queued tasks, so that every stack starts from the
# same queue.
import pickle
from uuid import UUID

import orjson

from authentik.brands.models import Brand
from authentik.events.models import Event
from authentik.tasks.models import Task, TaskState

for brand in Brand.objects.all():
    try:
        orjson.dumps(brand.attributes)
    except TypeError:
        brand.attributes = {}
        brand.save()

noise = Event.objects.filter(action="system_exception", context__http_request__path="/api/v3/core/brands/")
noise_ids = set(noise.values_list("event_uuid", flat=True))
for task in Task.objects.exclude(state__in=[TaskState.DONE, TaskState.REJECTED]):
    if not task.message:
        continue
    args = pickle.loads(bytes(task.message)).get("args") or ()  # nosec
    if any(isinstance(arg, UUID) and arg in noise_ids for arg in args):
        task.delete()
noise.delete()
print("[worker-prepare] ok")
