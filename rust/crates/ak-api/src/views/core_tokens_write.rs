//! Standard API-token writes for superusers.

use ak_auth::python::isspace;
use chrono::{DateTime, Datelike as _, SubsecRound as _, TimeDelta, Timelike as _, Utc};
use serde_json::Value;
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::{
    Answer, Decline,
    crud::{Field, Found, Kind, Name, Pk, PyDefault, Resource, Row, Spec, Valid},
    drf::{self, Context, Tenant, User},
    py::QueryDict,
    views::core_tokens::{ALLOW_DETAIL, ALLOW_LIST, FROM, MODEL, SELECT, find, serialize_tokens},
    write::{CharField, Data},
};

pub(crate) struct Tokens;

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

#[expect(clippy::unnecessary_wraps, reason = "the shape of crud::Validator")]
fn slug(value: &str) -> Result<Option<String>, Decline> {
    Ok((!value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    .then(|| {
        "Enter a valid \"slug\" consisting of letters, numbers, underscores or hyphens.".to_owned()
    }))
}

/// The whole-unit subset of Django's timedelta settings, exact to a
/// microsecond. Fractional values use Django's float rounding.
fn token_duration(expr: &str) -> Option<TimeDelta> {
    const UNITS: [(&str, i64); 7] = [
        ("microseconds", 1),
        ("milliseconds", 1_000),
        ("seconds", 1_000_000),
        ("minutes", 60_000_000),
        ("hours", 3_600_000_000),
        ("days", 86_400_000_000),
        ("weeks", 604_800_000_000),
    ];
    let mut values = [None; UNITS.len()];
    for pair in expr.split(';') {
        let (key, raw) = pair.split_once('=')?;
        if raw.contains('=') {
            return None;
        }
        let key = key.to_lowercase();
        if let Some(idx) = UNITS.iter().position(|(name, _)| *name == key) {
            let value = raw.trim_matches(isspace).parse::<i64>().ok()?;
            if value.unsigned_abs() > (1_u64 << 53_u32) {
                return None;
            }
            values[idx] = Some(i128::from(value) * i128::from(UNITS[idx].1));
        }
    }
    values.iter().any(Option::is_some).then_some(())?;
    let micros = i64::try_from(values.into_iter().flatten().sum::<i128>()).ok()?;
    Some(TimeDelta::microseconds(micros))
}

fn audit_name(row: &Row) -> Result<String, Decline> {
    let identifier = row["identifier"]
        .as_str()
        .ok_or(Decline("token identifier"))?;
    if !row["expiring"].as_bool().ok_or(Decline("token expiring"))? {
        return Ok(identifier.to_owned());
    }
    let expires = match row.get("expires") {
        Some(Value::Null) => "None".to_owned(),
        Some(Value::String(value)) => {
            let expires = DateTime::parse_from_rfc3339(value)
                .map_err(|_| Decline("token expiry"))?
                .with_timezone(&Utc);
            let fmt = if expires.nanosecond() == 0 {
                "%Y-%m-%d %H:%M:%S+00:00"
            } else {
                "%Y-%m-%d %H:%M:%S%.6f+00:00"
            };
            expires.format(fmt).to_string()
        }
        _ => return Err(Decline("token expiry")),
    };
    Ok(format!("{identifier} (expires={expires})"))
}

#[expect(
    clippy::missing_trait_methods,
    reason = "standard token writes use the default collection and relation hooks"
)]
impl Resource for Tokens {
    const SPEC: Spec = Spec {
        model: MODEL,
        pk: Pk::Uuid4,
        parent: None,
        fields: &[
            Field {
                name: "identifier",
                column: "identifier",
                kind: Kind::CharWith(
                    CharField {
                        max_length: Some(255),
                        ..CharField::new(true)
                    },
                    slug,
                ),
                required: true,
                unique: Some("Token with this identifier already exists."),
            },
            Field {
                name: "intent",
                column: "intent",
                kind: Kind::Choice(&["verification", "api", "recovery", "app_password"]),
                required: false,
                unique: None,
            },
            Field {
                name: "user",
                column: "user_id",
                kind: Kind::ForeignInt {
                    table: "authentik_core_user",
                    column: "id",
                },
                required: false,
                unique: None,
            },
            Field {
                name: "description",
                column: "description",
                kind: Kind::Char(CharField {
                    allow_blank: true,
                    ..CharField::new(false)
                }),
                required: false,
                unique: None,
            },
            Field {
                name: "expires",
                column: "expires",
                kind: Kind::NullableDateTime,
                required: false,
                unique: None,
            },
            Field {
                name: "expiring",
                column: "expiring",
                kind: Kind::Bool,
                required: false,
                unique: None,
            },
        ],
        defaults: &[
            ("description", PyDefault::Text("")),
            ("expiring", PyDefault::Bool(true)),
        ],
        unique_together: &[],
        audit: Some(Name::Fn(audit_name)),
        decline_keys: &[],
        auto_now: &[],
    };
    const ALLOW_LIST: &'static str = ALLOW_LIST;
    const ALLOW_DETAIL: &'static str = ALLOW_DETAIL;
    const SUPERUSER_ONLY: bool = true;
    // An independently rotated key must survive even a concurrent PATCH.
    const UPDATE_EXCLUDED_COLUMNS: &'static [&'static str] = &["key"];
    const PREPARE_SAVE: Option<crate::crud::PrepareSave> =
        Some(|ctx, tenant, user, _data, values, created| {
            Box::pin(prepare_save(ctx, tenant, user, values, created))
        });

    async fn find(
        ctx: &Context<'_>,
        query: &QueryDict,
        user: &User,
        pk: &str,
    ) -> Result<Result<Found, Answer>, Decline> {
        let row = match find(ctx, query, user, pk).await? {
            Ok(row) => row,
            Err(answer) => return Ok(Err(answer)),
        };
        let intent: &str = row.try_get("intent").map_err(db)?;
        let managed: Option<&str> = row.try_get("managed").map_err(db)?;
        if intent != "api" || managed.is_some() {
            return Err(Decline("nonstandard token"));
        }
        let uuid: Uuid = row.try_get("token_uuid").map_err(db)?;
        let owner: i32 = row.try_get("user_id").map_err(db)?;
        Ok(Ok(Found {
            pk: uuid.to_string(),
            owner: owner == user.subject().user_id,
        }))
    }

    async fn validate_field(
        _ctx: &Context<'_>,
        _user: &User,
        field: &'static str,
        value: &Value,
        current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        Ok(
            (field == "user" && current.is_some_and(|row| row.get("user_id") != Some(value)))
                .then(|| "User cannot be changed".to_owned()),
        )
    }

    async fn validate_attrs(
        _ctx: &Context<'_>,
        valid: &Valid,
        _current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        match valid.values.get("intent").and_then(Value::as_str) {
            None | Some("api") => Ok(None),
            Some("app_password") => Err(Decline("app password lifetime policy")),
            Some(intent) => Ok(Some(vec![("intent", format!("Invalid intent {intent}"))])),
        }
    }

    async fn render(
        conn: &mut PgConnection,
        query: &QueryDict,
        row: &Row,
        _data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let pk = row["token_uuid"]
            .as_str()
            .and_then(|pk| Uuid::parse_str(pk).ok())
            .ok_or(Decline("token pk"))?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} WHERE {FROM}.\"token_uuid\" = $1"
        )))
        .bind(pk)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        // DRF's tenant admission only serves the public schema.
        let avatars: String = sqlx::query_scalar(
            "SELECT avatars FROM authentik_tenants_tenant WHERE schema_name = 'public'",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        let mut tokens = serialize_tokens(conn, Utc::now(), &avatars, query, &rows).await?;
        let token = tokens.pop().ok_or(Decline("token gone"))?;
        Ok(drf::json(status, &token, allow))
    }
}

async fn prepare_save(
    ctx: &Context<'_>,
    tenant: &Tenant,
    user: &User,
    attrs: &mut Row,
    created: bool,
) -> Result<(), Decline> {
    let (duration, length): (String, i32) = sqlx::query_as(
        "SELECT default_token_duration, default_token_length FROM authentik_tenants_tenant \
         WHERE tenant_uuid = $1",
    )
    .bind(tenant.uuid)
    .fetch_one(ctx.pool)
    .await
    .map_err(db)?;
    let duration = token_duration(&duration).ok_or(Decline("token duration"))?;
    let expires = Utc::now()
        .trunc_subsecs(6)
        .checked_add_signed(duration)
        .filter(|dt| (1_i32..=9_999_i32).contains(&dt.year()))
        .ok_or(Decline("token expiry"))?;
    // TokenSerializer.validate() defaults omitted users to the request actor
    // even on PATCH. validate_user() has already checked explicitly supplied users.
    attrs
        .entry("user_id")
        .or_insert_with(|| Value::from(user.subject().user_id));
    attrs.insert("intent".into(), Value::String("api".to_owned()));
    // Even non-expiring API tokens get a fresh expiry.
    attrs.insert("expires".into(), Value::String(drf::datetime(expires)));
    if created {
        let length = usize::try_from(length)
            .ok()
            .filter(|length| *length > 0)
            .ok_or(Decline("token length"))?;
        attrs.insert(
            "key".into(),
            Value::String(ak_passwords::get_random_string(length)),
        );
    }
    Ok(())
}
