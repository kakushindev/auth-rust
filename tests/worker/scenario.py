# P5 worker differential (tests/worker/differential.py): the tasks the
# ported actors run, enqueued the same way on every stack before any worker
# starts. Run with `manage shell`; prints `[worker-scenario] ok`.
#
# Every stack is restored from one snapshot and runs this same script, so
# the rows it creates get the same primary keys everywhere; the events use
# fixed UUIDs. Schedules are paused so that no worker's scheduler adds
# tasks; the tasks the fixture and the servers' startup already queued stay
# and are part of the comparison.
from uuid import UUID

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from authentik.core.models import Application, Group, User
from authentik.events.models import (
    Event,
    Notification,
    NotificationRule,
    NotificationTransport,
    NotificationWebhookMapping,
    TransportMode,
)
from authentik.events.tasks import event_trigger_handler, notification_transport
from authentik.lib.utils.reflection import class_to_path
from authentik.outposts.consumer import build_outpost_group
from authentik.outposts.models import Outpost
from authentik.outposts.tasks import outpost_session_end
from authentik.policies.event_matcher.models import EventMatcherPolicy
from authentik.policies.expression.models import ExpressionPolicy
from authentik.policies.models import PolicyBinding
from authentik.providers.scim.models import SCIMProvider, SCIMProviderGroup, SCIMProviderUser
from authentik.providers.scim.tasks import scim_sync_delete_dispatch, scim_sync_m2m_dispatch
from authentik.root.ws.consumer import build_user_group
from authentik.tasks.schedules.models import Schedule

EVENT = {name: UUID(f"5e5e5e5e-0000-4000-8000-{i:012d}") for i, name in enumerate(
    ["hit", "repr", "loop", "anon", "mapped", "ip", "str_pk", "ghost_user"], start=1
)}
MISSING_EVENT = UUID("5e5e5e5e-dead-4000-8000-000000000000")

Schedule.objects.update(paused=True)
layer = get_channel_layer()

# Users and a group; the saves and memberships dispatch SCIM syncs.
admins = Group.objects.create(name="p5-admins")
u1 = User.objects.create(username="p5-u1", name="P5 One")
u2 = User.objects.create(username="p5-u2", name="P5 Two")
u3 = User.objects.create(username="p5-u3", name="P5 Three")
admins.users.add(u1, u2)
u3.ak_groups.add(admins)
akadmin = User.objects.get(username="akadmin")

# A SCIM provider assigned as a backchannel provider (dry run, an address
# that does not resolve), and one deletion with mappings on both providers.
template = SCIMProvider.objects.get(name="m4-scim")
p5_scim = SCIMProvider.objects.create(
    name="p5-scim", url="https://p5-scim.invalid/v2", token="t", dry_run=True,
    authorization_flow=template.authorization_flow, invalidation_flow=template.invalidation_flow,
)
app = Application.objects.create(name="P5 App", slug="p5-app")
app.backchannel_providers.add(p5_scim)
SCIMProviderUser.objects.create(scim_id="p5-scim-u3", user=u3, provider=p5_scim, attributes={})
SCIMProviderUser.objects.create(scim_id="p5-m4-u3", user=u3, provider=template, attributes={})
SCIMProviderGroup.objects.create(scim_id="p5-scim-admins", group=admins, provider=p5_scim, attributes={})
u3.delete()
scim_sync_delete_dispatch.send(class_to_path(Group), [(p5_scim.pk, "p5-ident"), (999999, "gone")])
scim_sync_m2m_dispatch.send(str(admins.pk), "post_remove", [u1.pk, u2.pk], True)
scim_sync_m2m_dispatch.send(u1.pk, "post_add", [str(admins.pk)], False)

# Notification rules. Local transports (one sent once, one with a webhook
# body mapping, which the Rust worker leaves to Python).
local = NotificationTransport.objects.create(name="p5-local", mode=TransportMode.LOCAL)
once = NotificationTransport.objects.create(name="p5-local-once", mode=TransportMode.LOCAL, send_once=True)
mapped = NotificationTransport.objects.create(
    name="p5-local-mapped", mode=TransportMode.LOCAL,
    webhook_mapping_body=NotificationWebhookMapping.objects.create(name="p5-map", expression="return {}"),
)


def rule(name, severity, transports, *, group=None, event_user=False):
    obj = NotificationRule.objects.create(
        name=name, severity=severity, destination_group=group, destination_event_user=event_user
    )
    obj.transports.set(transports)
    return obj


def matcher(name, target, order, *, negate=False, **attrs):
    policy = EventMatcherPolicy.objects.create(name=name, **attrs)
    PolicyBinding.objects.create(policy=policy, target=target, order=order, negate=negate)
    return policy


match = rule("p5-match", "warning", [local, once], group=admins, event_user=True)
hit = matcher("p5-m-action", match, 0, action="custom_p5_hit")
matcher("p5-m-app-model", match, 1, negate=True, app="authentik.core", model="authentik_core.user")
static = rule("p5-static", "notice", [local], event_user=True)
PolicyBinding.objects.create(group=admins, target=static, order=0)
PolicyBinding.objects.create(user=akadmin, target=static, order=1, negate=True)
expr = rule("p5-expr", "alert", [local], group=admins)
PolicyBinding.objects.create(
    policy=ExpressionPolicy.objects.create(name="p5-expr-policy", expression="return True"),
    target=expr, order=0,
)
matcher("p5-m-anon", rule("p5-anon", "notice", [local], group=admins), 0, action="custom_p5_anon")
matcher("p5-m-mapped", rule("p5-mapped", "notice", [mapped], event_user=True), 0, action="custom_p5_mapped")
matcher("p5-m-ip", rule("p5-ip", "alert", [once], event_user=True), 0, client_ip="192.0.2.55")

# A websocket client of u2: local notifications for u2 go to its channel.
async_to_sync(layer.group_add)(build_user_group(u2), "p5.client.u2")

# Events; each save dispatches the rules.
u1_ref = {"pk": u1.pk, "username": "p5-u1"}
for name, action, app_label, user, context, ip in [
    ("hit", "custom_p5_hit", "authentik.events", u1_ref, {"message": "p5 hit é \"q\""}, "192.0.2.55"),
    ("repr", "custom_p5_hit", "authentik.core", {"pk": akadmin.pk, "username": "akadmin"},
     {"model": {"app": "authentik_core", "model_name": "user", "pk": 5, "name": "x'y"}, "n": [1, True, None],
      "hyperlink": "https://p5.example.test/a?b=1", "hyperlink_label": "Open é"}, None),
    ("loop", "custom_p5_hit", "authentik.events", u1_ref, {"policy_uuid": str(hit.pk), "message": "loop"}, None),
    ("anon", "custom_p5_anon", "authentik.events", {}, {"message": "anonymous"}, None),
    ("mapped", "custom_p5_mapped", "authentik.events", {"pk": u2.pk, "username": "p5-u2"}, {"message": "m"}, None),
    ("ip", "custom_p5_other", "authentik.events", u1_ref, {}, "192.0.2.55"),
    ("str_pk", "custom_p5_hit", "authentik.events", {"pk": str(u1.pk)}, {"message": "s"}, None),
    ("ghost_user", "custom_p5_hit", "authentik.events", {"pk": 987654}, {"message": "ghost"}, None),
]:
    Event.objects.create(
        event_uuid=EVENT[name], action=action, app=app_label, user=user, context=context, client_ip=ip
    )

# Handlers and a transport for rows that do not exist.
event_trigger_handler.send(MISSING_EVENT, "p5-match")
event_trigger_handler.send(EVENT["hit"], "p5-no-such-rule")
notification_transport.send(local.pk, EVENT["hit"], 999999, match.pk)

# Notifications the cleanup removes (seen, or without an event) and keeps.
Notification.objects.create(user=u1, body="p5 seen", seen=True, event=Event.objects.get(event_uuid=EVENT["ip"]))
Notification.objects.create(user=u1, body="p5 orphan", seen=False)
Notification.objects.create(user=u2, body="p5 kept", seen=False, event=Event.objects.get(event_uuid=EVENT["ip"]))
Schedule.objects.get(actor_name="authentik.events.tasks.notification_cleanup").send()

# Session end: every outpost's group gets one listening channel.
for i, outpost in enumerate(Outpost.objects.order_by("name")):
    async_to_sync(layer.group_add)(build_outpost_group(outpost.pk), f"p5.outpost.{i}")
outpost_session_end.send("p5-session-key")

print("[worker-scenario] ok")
