//! `authentik.events.tasks`: notification dispatch for every saved event.
//!
//! `event_trigger_dispatch` sends one `event_trigger_handler` per
//! notification rule; the handler runs the rule's policies against the
//! event and sends one `notification_transport` per transport and
//! destination user; the transport task delivers. Local delivery (a
//! `Notification` row, plus a websocket message to the user's open
//! sessions) is reproduced when the user has no open session; email and
//! webhook delivery, webhook mappings and connected users decline.
//! `notification_cleanup` is the scheduled cleanup of seen notifications
//! and those whose event expired.

use ak_auth::python::{PyValue, json_loads};
use ak_events::task::{RelObj, enqueue_with};
use ak_pickle::write::Obj;
use serde_json::{Map, Value as Json};
use sqlx::Row as _;
use uuid::Uuid;

use crate::{
    Decline, channels, db,
    message::{Arg, int, text, to_obj, uuid},
    policy::{EventFacts, rule_passes},
    pyrepr::str_of,
    task::Ctx,
};

pub const DISPATCH: &str = "authentik.events.tasks.event_trigger_dispatch";
pub const HANDLER: &str = "authentik.events.tasks.event_trigger_handler";
pub const TRANSPORT: &str = "authentik.events.tasks.notification_transport";
pub const CLEANUP: &str = "authentik.events.tasks.notification_cleanup";

fn enqueue_err(err: &ak_events::Error) -> Decline {
    match *err {
        ak_events::Error::Database(_) => Decline("database error"),
        ak_events::Error::Unsupported(what) => Decline(what),
    }
}

/// `NotificationRule.objects.all()` (`NotificationRule` joined to its
/// `PolicyBindingModel` parent, no ordering).
const RULES: &str = "SELECT r.policybindingmodel_ptr_id, r.name FROM \
                     authentik_events_notificationrule r INNER JOIN \
                     authentik_policies_policybindingmodel p ON r.policybindingmodel_ptr_id = \
                     p.pbm_uuid";

fn arg(args: &[Arg], i: usize) -> Result<&Arg, Decline> {
    args.get(i).ok_or(Decline("missing argument"))
}

fn arity(args: &[Arg], n: usize) -> Result<(), Decline> {
    if args.len() == n {
        Ok(())
    } else {
        Err(Decline("argument count"))
    }
}

/// `event_trigger_dispatch(event_uuid)`.
pub async fn dispatch(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    arity(args, 1)?;
    let event_uuid = to_obj(arg(args, 0)?).ok_or(Decline("event uuid argument"))?;
    let rules: Vec<(Uuid, String)> = sqlx::query_as(RULES)
        .fetch_all(&mut *ctx.conn)
        .await
        .map_err(db)?;
    let now = chrono::Utc::now();
    for (pk, name) in rules {
        enqueue_with(
            ctx.conn,
            ctx.tenant(),
            HANDLER,
            vec![event_uuid.clone(), Obj::Str(name)],
            Some(RelObj {
                app_label: "authentik_events",
                model: "notificationrule",
                id: pk.hyphenated().to_string(),
            }),
            None,
            now,
        )
        .await
        .map_err(|err| enqueue_err(&err))?;
    }
    Ok(())
}

struct Event {
    action: String,
    app: String,
    context: PyValue,
    client_ip: Option<String>,
    user: PyValue,
}

async fn load_event(ctx: &mut Ctx<'_>, event_uuid: Uuid) -> Result<Option<Event>, Decline> {
    let row = sqlx::query(
        "SELECT action, app, context::text, host(client_ip), \"user\"::text FROM \
         authentik_events_event WHERE event_uuid = $1",
    )
    .bind(event_uuid)
    .fetch_optional(&mut *ctx.conn)
    .await
    .map_err(db)?;
    let Some(row) = row else { return Ok(None) };
    let json = |i: usize| -> Result<PyValue, Decline> {
        let text: String = row.try_get(i).map_err(db)?;
        json_loads(text.as_bytes()).map_err(|_| Decline("event json"))
    };
    Ok(Some(Event {
        action: row.try_get(0).map_err(db)?,
        app: row.try_get(1).map_err(db)?,
        context: json(2)?,
        client_ip: row.try_get(3).map_err(db)?,
        user: json(4)?,
    }))
}

/// `event.user.get("pk")` as an `int` (or absent).
fn event_user_pk(event: &Event) -> Result<Option<i32>, Decline> {
    match event.user.get("pk") {
        None | Some(PyValue::None) => Ok(None),
        Some(PyValue::Int(digits)) => digits
            .parse()
            .map(Some)
            .map_err(|_| Decline("event user pk")),
        Some(_) => Err(Decline("event user pk type")),
    }
}

/// `event_trigger_handler(event_uuid, trigger_name)`.
pub async fn handler(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    arity(args, 2)?;
    let event_arg = arg(args, 0)?;
    let event_uuid = uuid(event_arg).ok_or(Decline("event uuid argument"))?;
    let trigger_name = text(arg(args, 1)?).ok_or(Decline("trigger name argument"))?;

    let Some(event) = load_event(ctx, event_uuid).await? else {
        let mut attributes = Map::new();
        // `sanitize_item(UUID)` is the hex form.
        attributes.insert(
            "event_uuid".to_owned(),
            Json::String(event_uuid.simple().to_string()),
        );
        ctx.warning("event doesn't exist yet or anymore".to_owned(), attributes);
        return Ok(());
    };

    let trigger = sqlx::query(
        "SELECT r.policybindingmodel_ptr_id, r.destination_group_id, r.destination_event_user \
         FROM authentik_events_notificationrule r INNER JOIN \
         authentik_policies_policybindingmodel p ON r.policybindingmodel_ptr_id = p.pbm_uuid \
         WHERE r.name = $1",
    )
    .bind(trigger_name)
    .fetch_optional(&mut *ctx.conn)
    .await
    .map_err(db)?;
    let Some(trigger) = trigger else {
        return Ok(());
    };
    let rule: Uuid = trigger.try_get(0).map_err(db)?;
    let destination_group: Option<Uuid> = trigger.try_get(1).map_err(db)?;
    let destination_event_user: bool = trigger.try_get(2).map_err(db)?;

    if let Some(policy_uuid) = event.context.get("policy_uuid") {
        // `PolicyBinding.objects.filter(target__in=<rules>, policy=policy_uuid)`.
        let policy = match policy_uuid {
            PyValue::Str(s) => s
                .to_string_lossless()
                .and_then(|s| Uuid::try_parse(&s).ok())
                .ok_or(Decline("policy_uuid value"))?,
            _ => return Err(Decline("policy_uuid type")),
        };
        let looped: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM authentik_policies_policybinding WHERE target_id IN \
             (SELECT p.pbm_uuid FROM authentik_events_notificationrule r INNER JOIN \
             authentik_policies_policybindingmodel p ON r.policybindingmodel_ptr_id = p.pbm_uuid) \
             AND policy_id = $1)",
        )
        .bind(policy)
        .fetch_one(&mut *ctx.conn)
        .await
        .map_err(db)?;
        if looped {
            return Ok(());
        }
    }

    let event_user = event_user_pk(&event)?;
    let mut user_id: Option<i32> = match event_user {
        Some(pk) => sqlx::query_scalar("SELECT id FROM authentik_core_user WHERE id = $1")
            .bind(pk)
            .fetch_optional(&mut *ctx.conn)
            .await
            .map_err(db)?,
        None => None,
    };
    if user_id.is_none() {
        // `get_anonymous_user()`; its absence ends the task.
        user_id = sqlx::query_scalar(
            "SELECT id FROM authentik_core_user WHERE username = 'AnonymousUser'",
        )
        .fetch_optional(&mut *ctx.conn)
        .await
        .map_err(db)?;
    }
    let Some(user_id) = user_id else {
        return Ok(());
    };

    let facts = EventFacts {
        action: &event.action,
        app: &event.app,
        client_ip: event.client_ip.as_deref(),
        context: &event.context,
    };
    let timeout = ctx.settings.cache_timeout_policies;
    if !rule_passes(ctx.conn, rule, user_id, &facts, timeout).await? {
        return Ok(());
    }

    let transports: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT t.uuid, t.send_once FROM authentik_events_notificationtransport t INNER JOIN \
         authentik_events_notificationrule_transports j ON t.uuid = j.notificationtransport_id \
         WHERE j.notificationrule_id = $1",
    )
    .bind(rule)
    .fetch_all(&mut *ctx.conn)
    .await
    .map_err(db)?;
    let now = chrono::Utc::now();
    let mut count = 0_usize;
    for (transport, send_once) in transports {
        // `trigger.destination_users(event)`, evaluated per transport.
        let mut users: Vec<i64> = Vec::new();
        if destination_event_user && let Some(pk) = event_user.filter(|&pk| pk != 0_i32) {
            users.push(i64::from(pk));
        }
        if let Some(group) = destination_group {
            let members: Vec<i32> = sqlx::query_scalar(
                "SELECT u.id FROM authentik_core_user u INNER JOIN authentik_core_user_groups g \
                 ON u.id = g.user_id WHERE g.group_id = $1",
            )
            .bind(group)
            .fetch_all(&mut *ctx.conn)
            .await
            .map_err(db)?;
            users.extend(members.into_iter().map(i64::from));
        }
        for user in users {
            enqueue_with(
                ctx.conn,
                ctx.tenant(),
                TRANSPORT,
                vec![
                    Obj::uuid(transport.as_u128()),
                    Obj::uuid(event_uuid.as_u128()),
                    Obj::Int(i128::from(user)),
                    Obj::uuid(rule.as_u128()),
                ],
                Some(RelObj {
                    app_label: "authentik_events",
                    model: "notificationtransport",
                    id: transport.hyphenated().to_string(),
                }),
                None,
                now,
            )
            .await
            .map_err(|err| enqueue_err(&err))?;
            count += 1;
            if send_once {
                break;
            }
        }
    }
    ctx.info(format!("Created {count} notification tasks"), Map::new());
    Ok(())
}

/// A primary key argument for a UUID column (a `UUID` or its text).
fn uuid_arg(value: &Arg) -> Result<Uuid, Decline> {
    uuid(value)
        .or_else(|| Uuid::try_parse(text(value)?).ok())
        .ok_or(Decline("uuid argument"))
}

/// `str(value)` for a `TextField`, `None` kept.
fn text_field(value: Option<&PyValue>) -> Result<Option<String>, Decline> {
    match value {
        None | Some(PyValue::None) => Ok(None),
        Some(v) => str_of(v).map(Some).ok_or(Decline("text field value")),
    }
}

/// `Event.summary`.
fn summary(event: &Event) -> Result<String, Decline> {
    if let Some(message) = event.context.get("message") {
        return text_field(Some(message))?.ok_or(Decline("event message is None"));
    }
    let context = str_of(&event.context).ok_or(Decline("event context repr"))?;
    Ok(format!("{}: {context}", event.action))
}

/// `notification_transport(transport_pk, event_pk, user_pk, trigger_pk)`.
pub async fn transport(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    arity(args, 4)?;
    let transport_pk = uuid_arg(arg(args, 0)?)?;
    let event_pk = uuid_arg(arg(args, 1)?)?;
    // `User.objects.filter(pk=user_pk)`: an `int`, or a `str` of digits
    // (`destination_users` passes the event's `user["pk"]` as it is).
    let user_pk_arg = arg(args, 2)?;
    let user_pk = int(user_pk_arg)
        .or_else(|| {
            let digits = text(user_pk_arg)?;
            (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                .then(|| digits.parse().ok())
                .flatten()
        })
        .ok_or(Decline("user pk argument"))?;
    let trigger_pk = uuid_arg(arg(args, 3)?)?;

    let Some(event) = load_event(ctx, event_pk).await? else {
        return Ok(());
    };
    let user: Option<(i32, Uuid)> =
        sqlx::query_as("SELECT id, uuid FROM authentik_core_user WHERE id = $1")
            .bind(user_pk)
            .fetch_optional(&mut *ctx.conn)
            .await
            .map_err(db)?;
    let Some((user_id, user_uuid)) = user else {
        return Ok(());
    };
    let severity: Option<String> = sqlx::query_scalar(
        "SELECT severity FROM authentik_events_notificationrule WHERE policybindingmodel_ptr_id \
         = $1",
    )
    .bind(trigger_pk)
    .fetch_optional(&mut *ctx.conn)
    .await
    .map_err(db)?;
    let Some(severity) = severity else {
        return Ok(());
    };
    // The `Notification` is built before the transport is looked up.
    let body = summary(&event)?;
    let hyperlink = text_field(event.context.get("hyperlink"))?;
    let hyperlink_label = text_field(event.context.get("hyperlink_label"))?;
    let transport: Option<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT mode, webhook_mapping_body_id FROM authentik_events_notificationtransport WHERE \
         uuid = $1",
    )
    .bind(transport_pk)
    .fetch_optional(&mut *ctx.conn)
    .await
    .map_err(db)?;
    let Some((mode, mapping)) = transport else {
        return Ok(());
    };
    if mode != "local" {
        return Err(Decline("notification transport mode"));
    }
    if mapping.is_some() {
        return Err(Decline("notification webhook mapping"));
    }
    // The websocket message carries `NotificationSerializer` data; only a
    // user without open sessions is reproduced.
    let group = channels::group_name(&format!("group_client_user_{}", user_uuid.hyphenated()));
    if !channels::group_channels(ctx.conn, &group).await?.is_empty() {
        return Err(Decline("notification for a connected user"));
    }
    sqlx::query(
        "INSERT INTO authentik_events_notification (uuid, severity, body, created, seen, \
         event_id, user_id, hyperlink, hyperlink_label) VALUES ($1, $2, $3, $4, false, $5, $6, \
         $7, $8)",
    )
    .bind(Uuid::new_v4())
    .bind(severity)
    .bind(body)
    .bind(chrono::Utc::now())
    .bind(event_pk)
    .bind(user_id)
    .bind(hyperlink)
    .bind(hyperlink_label)
    .execute(&mut *ctx.conn)
    .await
    .map_err(db)?;
    Ok(())
}

/// `notification_cleanup()`.
pub async fn cleanup(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    arity(args, 0)?;
    let deleted =
        sqlx::query("DELETE FROM authentik_events_notification WHERE event_id IS NULL OR seen")
            .execute(&mut *ctx.conn)
            .await
            .map_err(db)?;
    ctx.info(
        format!("Expired {} Notifications", deleted.rows_affected()),
        Map::new(),
    );
    Ok(())
}
