//! The Django User stored as `pending_user` after ordinary identification.

use ak_pickle::write::Obj;
use chrono::{DateTime, Datelike as _, Timelike as _, Utc};
use serde_json::Value;
use sqlx::{PgConnection, Row as _, types::Json};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::Decline;

// The collision check precedes admission so unsupported matches can reach
// Django's own throttle. Limit this uncharged lookup to one per process.
static ELIGIBILITY: Semaphore = Semaphore::const_new(1);

/// The native subset starts with an exact, indexed username match. Preserve
/// Django's first-match ordering if a different account also matches.
pub(super) async fn eligible(conn: &mut PgConnection, identifier: &str) -> Result<i32, Decline> {
    let _permit = ELIGIBILITY
        .try_acquire()
        .map_err(|_| Decline("pending user eligibility busy"))?;
    sqlx::query_scalar(
        "SELECT exact.id FROM authentik_core_user AS exact
         WHERE exact.username = $1 AND exact.is_active AND exact.type = 'internal'
           AND exact.attributes = '{}'::jsonb
           AND LEAST(exact.date_joined, exact.last_login, exact.password_change_date, exact.last_updated)
               >= TIMESTAMPTZ '0001-01-01 00:00:00+00'
           AND GREATEST(exact.date_joined, exact.last_login, exact.password_change_date, exact.last_updated)
               < TIMESTAMPTZ '10000-01-01 00:00:00+00'
           AND NOT EXISTS (
               SELECT FROM authentik_core_user AS earlier WHERE earlier.id < exact.id
               AND (UPPER(earlier.username::text) = UPPER($1::text)
                 OR UPPER(earlier.email::text) = UPPER($1::text))
           )",
    )
    .bind(identifier)
    .fetch_optional(conn)
    .await
    .map_err(|_| Decline("pending user eligibility read"))?
    .ok_or(Decline("pending user eligibility"))
}

/// The caller validates the identification stage and identifier, and keeps the
/// connection in the session write transaction so the matched row stays locked.
pub(super) async fn lookup(
    conn: &mut PgConnection,
    identifier: &str,
    expected_id: i32,
) -> Result<Obj, Decline> {
    lookup_with(conn, identifier, expected_id, None)
        .await
        .map(|(user, _)| user)
}

/// [`lookup`], optionally with the `backend` attribute `authenticate()`
/// sets after the model fields, and the stored password hash.
pub(super) async fn lookup_with(
    conn: &mut PgConnection,
    identifier: &str,
    expected_id: i32,
    backend: Option<&str>,
) -> Result<(Obj, String), Decline> {
    // Check eligibility after selecting Django's first match. Check the date
    // range before decoding because SQLx can panic on PostgreSQL infinities.
    let row = sqlx::query(
        "SELECT id, password, last_login, username, first_name, last_name, email, \
                is_active, date_joined, attributes, uuid, name, path, type, \
                password_change_date, last_updated, \
                LEAST(date_joined, last_login, password_change_date, last_updated) \
                  >= TIMESTAMPTZ '0001-01-01 00:00:00+00' \
                AND GREATEST(date_joined, last_login, password_change_date, last_updated) \
                  < TIMESTAMPTZ '10000-01-01 00:00:00+00' AS dates_supported \
         FROM authentik_core_user \
         WHERE UPPER(username::text) = UPPER($1::text) \
            OR UPPER(email::text) = UPPER($1::text) \
         ORDER BY id LIMIT 1 FOR SHARE NOWAIT",
    )
    .bind(identifier)
    .fetch_optional(conn)
    .await
    .map_err(|_| Decline("pending user lookup"))?
    .ok_or(Decline("pending user missing"))?;

    let decode = |_| Decline("pending user model fields");
    let active: bool = row.try_get("is_active").map_err(decode)?;
    let user_type: String = row.try_get("type").map_err(decode)?;
    let Json(attributes): Json<Value> = row.try_get("attributes").map_err(decode)?;
    if !active
        || user_type != "internal"
        || !attributes
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
    {
        return Err(Decline("pending user eligibility"));
    }
    if !row.try_get::<bool, _>("dates_supported").map_err(decode)? {
        return Err(Decline("pending user datetime"));
    }

    let id: i32 = row.try_get("id").map_err(decode)?;
    if id != expected_id {
        return Err(Decline("pending user changed"));
    }
    let uuid: Uuid = row.try_get("uuid").map_err(decode)?;
    let password: String = row.try_get("password").map_err(decode)?;
    let last_login = row
        .try_get::<Option<DateTime<Utc>>, _>("last_login")
        .map_err(decode)?
        .map(utc_datetime)
        .transpose()?
        .unwrap_or(Obj::None);
    let text = |name: &str| row.try_get(name).map(Obj::Str).map_err(decode);
    let date = |name: &str| utc_datetime(row.try_get(name).map_err(decode)?);
    // Django's concrete field order, pinned by ak-pickle's pending User vectors.
    let mut fields = vec![
        ("id", Obj::Int(i128::from(id))),
        ("password", text("password")?),
        ("last_login", last_login),
        ("username", text("username")?),
        ("first_name", text("first_name")?),
        ("last_name", text("last_name")?),
        ("email", text("email")?),
        ("is_active", Obj::Bool(active)),
        ("date_joined", date("date_joined")?),
        ("attributes", Obj::Dict(Vec::new())),
        ("uuid", Obj::uuid(uuid.as_u128())),
        ("name", text("name")?),
        ("path", text("path")?),
        ("type", Obj::Str(user_type)),
        ("password_change_date", date("password_change_date")?),
        ("last_updated", date("last_updated")?),
    ];
    if let Some(backend) = backend {
        fields.push(("backend", Obj::str(backend)));
    }
    Ok((
        Obj::model("authentik_core", "User", fields, ak_events::DJANGO_VERSION),
        password,
    ))
}

pub(super) fn utc_datetime(value: DateTime<Utc>) -> Result<Obj, Decline> {
    let invalid = Decline("pending user datetime");
    let year = u16::try_from(value.year()).map_err(|_| invalid)?;
    let nanos = value.nanosecond();
    if !(1..=9999).contains(&year) || nanos >= 1_000_000_000 || !nanos.is_multiple_of(1000) {
        return Err(invalid);
    }

    // CPython's datetime.__reduce_ex__(5) stores the year and microseconds
    // big-endian, followed in the reduction arguments by the UTC timezone.
    let mut packed = Vec::with_capacity(10);
    packed.extend(year.to_be_bytes());
    for part in [
        value.month(),
        value.day(),
        value.hour(),
        value.minute(),
        value.second(),
    ] {
        packed.push(u8::try_from(part).map_err(|_| invalid)?);
    }
    let [_, high, middle, low] = value.timestamp_subsec_micros().to_be_bytes();
    packed.extend([high, middle, low]);

    let utc = Obj::Reduce {
        callable: Box::new(Obj::global("datetime", "timezone")),
        args: vec![Obj::Reduce {
            callable: Box::new(Obj::global("datetime", "timedelta")),
            args: vec![Obj::Int(0), Obj::Int(0), Obj::Int(0)],
            state: None,
        }],
        state: None,
    };
    Ok(Obj::Reduce {
        callable: Box::new(Obj::global("datetime", "datetime")),
        args: vec![Obj::Bytes(packed), utc],
        state: None,
    })
}
