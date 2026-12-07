# P5 worker differential (differential.py): one stack's state after its
# workers, in a form the stacks compare in. Run inside the stack's server
# container with `manage shell -c`, after `SINCE = <epoch>` (when the
# scenario started); prints `[worker-probe] <json>`.
#
# Rows the scenario or the workers created get random UUIDs per stack, so
# every UUID (hyphenated or hex, also inside strings) of a row with a
# natural name becomes that name. Tasks are those whose message
# capture.sql kept (everything queued when the scenario began and
# everything enqueued since) of the ported actors and of the tasks they
# send. Tasks whose outcome depends on the network
# (the SCIM syncs themselves, email and webhook notifications) are compared
# by what was enqueued only.
import base64
import json
import pickle
import re
import zlib
from datetime import UTC, datetime
from uuid import UUID

import msgpack
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.models import Model

from authentik.core.models import Application, Group, PropertyMapping, User
from authentik.events.models import Event, Notification, NotificationRule, NotificationTransport, TransportMode
from authentik.outposts.models import Outpost
from authentik.policies.models import Policy, PolicyBinding
from authentik.tasks.models import Task, TaskLog
from authentik.tasks.schedules.models import Schedule

PORTED = {
    "authentik.events.tasks.event_trigger_dispatch",
    "authentik.events.tasks.event_trigger_handler",
    "authentik.events.tasks.notification_transport",
    "authentik.events.tasks.notification_cleanup",
    "authentik.outposts.tasks.outpost_session_end",
    "authentik.providers.scim.tasks.scim_sync_direct_dispatch",
    "authentik.providers.scim.tasks.scim_sync_m2m_dispatch",
    "authentik.providers.scim.tasks.scim_sync_delete_dispatch",
}
LOOSE = {
    "authentik.providers.scim.tasks.scim_sync_direct",
    "authentik.providers.scim.tasks.scim_sync_delete",
    "authentik.providers.scim.tasks.scim_sync_m2m",
}
TRANSPORT = "authentik.events.tasks.notification_transport"
UUIDS = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32}")
since = datetime.fromtimestamp(SINCE, UTC)  # noqa: F821 (set by differential.py)

labels = {}


def name(pk, label):
    labels[str(pk)] = labels[pk.hex] = label


for obj in NotificationRule.objects.all():
    name(obj.pk, f"rule:{obj.name}")
    name(obj.pbm_uuid, f"rule:{obj.name}")
for obj in NotificationTransport.objects.all():
    name(obj.pk, f"transport:{obj.name}")
for obj in PropertyMapping.objects.all():
    name(obj.pk, f"mapping:{obj.name}")
for obj in Group.objects.all():
    name(obj.pk, f"group:{obj.name}")
for obj in User.objects.all():
    name(obj.uuid, f"user-uuid:{obj.username}")
for obj in Policy.objects.all():
    name(obj.pk, f"policy:{obj.name}")
for obj in Application.objects.all():
    name(obj.pbm_uuid, f"app:{obj.slug}")
for obj in Outpost.objects.all():
    name(obj.pk, f"outpost:{obj.name}")
for obj in Schedule.objects.all():
    name(obj.pk, f"schedule:{obj.actor_name}:{obj.identifier}")
for obj in Event.objects.filter(created__gte=since).exclude(action__startswith="custom_p5_"):
    name(obj.pk, f"event:{obj.action}:{obj.context.get('actor', '')}:{obj.context.get('message', '')}")
for obj in PolicyBinding.objects.all():
    target = labels.get(str(obj.target_id), "pbm")
    subject = labels.get(str(obj.policy_id)) or labels.get(str(obj.group_id)) or f"user:{obj.user_id}"
    name(obj.pk, f"binding:{target}:{obj.order}:{subject}")


def text(value):
    return UUIDS.sub(lambda m: labels.get(m.group(0), m.group(0)), value)


def norm(value, path=()):
    """Containers and objects, recursively; a reference back to an object on
    the current path becomes its position on that path."""
    if id(value) in path:
        return ["<cycle>", path.index(id(value))]
    path = (*path, id(value))
    if isinstance(value, Model):
        meta = value._meta
        fields = {k: norm(v, path) for k, v in sorted(vars(value).items()) if k != "_state"}
        return {"__model__": f"{meta.app_label}.{meta.model_name}", "fields": fields}
    if isinstance(value, dict):
        return {text(str(k)): norm(v, path) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [norm(v, path) for v in value]
        return sorted(items, key=json.dumps) if isinstance(value, (set, frozenset)) else items
    if isinstance(value, str):
        return text(value)
    if isinstance(value, UUID):
        return text(str(value))
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    if hasattr(value, "__slots__") and not hasattr(value, "__dict__"):
        slots = [s for cls in type(value).__mro__ for s in getattr(cls, "__slots__", ())]
        return {"__class__": type(value).__qualname__, **{s: norm(getattr(value, s, None), path) for s in slots}}
    if hasattr(value, "__dict__"):
        return {"__class__": type(value).__qualname__, **{k: norm(v, path) for k, v in vars(value).items()}}
    return text(str(value))


def ordered(rows):
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


with connection.cursor() as cursor:
    cursor.execute("SELECT message_id, message FROM p5_task_message")
    messages = {row[0]: pickle.loads(bytes(row[1])) for row in cursor.fetchall()}  # nosec
    cursor.execute(
        # The time to live, to 10 seconds (Python computes the expiry just
        # before its write, Rust at the start of the policy evaluation).
        "SELECT cache_key, value, round(extract(epoch FROM expires - at) / 10) * 10 FROM p5_cache_write "
        "WHERE cache_key LIKE 'public::1:goauthentik.io/policies/%'"
    )
    cache = [
        {"key": text(key), "value": norm(pickle.loads(base64.b64decode(value))), "ttl": int(ttl)}  # nosec
        for key, value, ttl in cursor.fetchall()
    ]
    cursor.execute("SELECT channel, message, round(ttl) FROM p5_channel_message WHERE channel LIKE '%p5.%'")
    channel_messages = []
    for channel, message, ttl in cursor.fetchall():
        body = msgpack.unpackb(zlib.decompress(bytes(message)), raw=False)
        if body.get("type") == "event.notification":
            body.pop("id", None)
            data = body.get("data", {})
            for volatile in ("pk", "created"):
                data.pop(volatile, None)
            # The event was created on each stack at its own time, and the
            # fallback brand's pk is random per process.
            event = data.get("event") or {}
            for volatile in ("created", "expires"):
                event.pop(volatile, None)
            (event.get("brand") or {}).pop("pk", None)
        channel_messages.append({"channel": channel, "message": norm(body), "ttl": int(ttl)})

content_types = {ct.pk: f"{ct.app_label}.{ct.model}" for ct in ContentType.objects.all()}
modes = {str(t.pk): t.mode for t in NotificationTransport.objects.all()}
tasks = []
for task in Task.objects.filter(message_id__in=list(messages), actor_name__in=PORTED | LOOSE):
    message = messages[task.message_id]
    entry = {
        "actor": task.actor_name,
        "args": norm(message.get("args")),
        "kwargs": norm(message.get("kwargs")),
        "uid": norm(task._uid),
        "rel_obj": [content_types.get(task.rel_obj_content_type_id), norm(task.rel_obj_id)],
    }
    args = message.get("args") or ()
    network = task.actor_name == TRANSPORT and args and modes.get(str(args[0])) not in (None, TransportMode.LOCAL)
    if task.actor_name not in LOOSE and not network:
        logs = TaskLog.objects.filter(task=task).order_by("timestamp")
        entry |= {
            "state": task.state,
            "aggregated_status": task.aggregated_status,
            "retries": task.retries,
            "result": repr(pickle.loads(task.result)) if task.result else None,  # nosec
            "result_expiry": task.result_expiry is not None,
            "eta": task.eta is not None,
            "logs": [[norm(log.event), log.log_level, log.logger, norm(log.attributes), log.previous] for log in logs],
        }
    tasks.append(entry)

notifications = [
    {
        "user": n.user.username,
        "severity": n.severity,
        "body": norm(n.body),
        "event": norm(str(n.event_id)) if n.event_id else None,
        "hyperlink": n.hyperlink,
        "hyperlink_label": n.hyperlink_label,
        "seen": n.seen,
    }
    for n in Notification.objects.select_related("user")
]
new_events = {}
for event in Event.objects.filter(created__gte=since):
    key = f"{event.action}:{event.app}"
    new_events[key] = new_events.get(key, 0) + 1

print("[worker-probe] " + json.dumps({
    "tasks": ordered(tasks),
    "notifications": ordered(notifications),
    "cache": ordered(cache),
    "channel_messages": ordered(channel_messages),
    "events": dict(sorted(new_events.items())),
}, sort_keys=True))
