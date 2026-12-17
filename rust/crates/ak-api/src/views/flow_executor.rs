//! Anonymous identification GET for the default authentication flow.

use ak_auth::cookie::{self, SessionResponse};
use ak_pickle::write::dumps;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{SubsecRound as _, TimeDelta};
use http::header;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Row as _, Transaction};
use uuid::Uuid;

use super::{core_applications, flow_password, flow_plan, flow_session, page_load};
use crate::{
    Answer, Decline, ExecutorAdmission, cache,
    drf::{self, ApiRequest, Context},
    py::QueryDict,
    session, write,
};

/// `QS_KEY_TOKEN`: the query key that restores a stored plan.
pub(super) const FLOW_TOKEN: &str = "flow_token";

pub(super) fn quote_plus(value: &str) -> String {
    const ESCAPE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'_')
        .remove(b'-')
        .remove(b'.')
        .remove(b'~');
    utf8_percent_encode(value, ESCAPE)
        .to_string()
        .replace("%20", "+")
}

fn cancel_url(next: Option<&str>) -> String {
    const URL: &str = "/flows/-/cancel/";
    next.filter(|value| !value.is_empty()).map_or_else(
        || URL.to_owned(),
        |value| format!("{URL}?next={}", quote_plus(value)),
    )
}

pub(super) fn new_session_key() -> Result<String, Decline> {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let rng = SystemRandom::new();
    let mut key = String::with_capacity(32);
    while key.len() < 32 {
        let mut bytes = [0_u8; 64];
        rng.fill(&mut bytes)
            .map_err(|_| Decline("flow session random source"))?;
        // Rejection sampling keeps the 36-way choice uniform.
        key.extend(
            bytes
                .into_iter()
                .filter(|n| *n < 252_u8)
                .take(32 - key.len())
                .map(|n| char::from(ALPHABET[usize::from(n % 36_u8)])),
        );
    }
    Ok(key)
}

#[derive(sqlx::FromRow)]
pub(super) struct Flow {
    pub(super) flow_uuid: Uuid,
    pub(super) title: String,
    background: String,
    layout: String,
}

pub(super) async fn flow(conn: &mut PgConnection) -> Result<Flow, Decline> {
    sqlx::query_as(
        "SELECT f.flow_uuid, f.title, f.background, f.layout FROM authentik_flows_flow f \
         WHERE f.slug = 'default-authentication-flow' AND f.designation = 'authentication' \
         AND f.authentication IN ('none', 'require_unauthenticated') \
         AND NOT EXISTS (SELECT 1 FROM authentik_policies_policybinding p \
                        WHERE p.target_id = f.policybindingmodel_ptr_id AND p.enabled)",
    )
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("flow designation or policy"))
}

pub(super) fn session_expires(ctx: &Context<'_>) -> Result<chrono::DateTime<chrono::Utc>, Decline> {
    let settings = ctx.sessions.ok_or(Decline("executor session settings"))?;
    let ttl = std::time::Duration::try_from_secs_f64(settings.cookie_age)
        .ok()
        .filter(|age| !age.is_zero() && age.subsec_nanos() == 0)
        .and_then(|age| TimeDelta::from_std(age).ok())
        .ok_or(Decline("executor session expiry"))?;
    ctx.now
        .checked_add_signed(ttl)
        .ok_or(Decline("executor session expiry"))
}

async fn identification(conn: &mut PgConnection, id: Uuid, info: Value) -> Result<Value, Decline> {
    let stage = sqlx::query(
        "SELECT i.user_fields, i.show_source_labels, i.enable_remember_me, i.password_stage_id, \
         p.allow_show_password FROM authentik_stages_identification_identificationstage i \
         LEFT JOIN authentik_stages_password_passwordstage p ON p.stage_ptr_id = i.password_stage_id \
         WHERE i.stage_ptr_id = $1 AND i.captcha_stage_id IS NULL AND i.webauthn_stage_id IS NULL \
         AND i.enrollment_flow_id IS NULL AND i.recovery_flow_id IS NULL AND i.passwordless_flow_id IS NULL \
         AND NOT EXISTS (SELECT 1 FROM authentik_stages_identification_identificationstage_sources rel \
                         JOIN authentik_core_source s ON s.policybindingmodel_ptr_id = rel.source_id \
                         WHERE rel.identificationstage_id = i.stage_ptr_id AND s.enabled)",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("identification integrations"))?;
    let fields: Vec<String> = stage.try_get(0).map_err(flow_plan::db)?;
    let show_source_labels: bool = stage.try_get(1).map_err(flow_plan::db)?;
    let enable_remember_me: bool = stage.try_get(2).map_err(flow_plan::db)?;
    let password_stage: Option<Uuid> = stage.try_get(3).map_err(flow_plan::db)?;
    let show_password: Option<bool> = stage.try_get(4).map_err(flow_plan::db)?;
    if fields
        .iter()
        .any(|field| !matches!(field.as_str(), "email" | "username"))
        || (password_stage.is_some() && show_password.is_none())
    {
        return Err(Decline("identification fields"));
    }
    Ok(json!({
        "component": "ak-stage-identification", "flow_info": info,
        "user_fields": fields, "password_fields": password_stage.is_some(),
        "allow_show_password": show_password.unwrap_or(false), "flow_designation": "authentication",
        "captcha_stage": null, "primary_action": "Log in", "sources": [],
        "show_source_labels": show_source_labels, "enable_remember_me": enable_remember_me,
        "passkey_challenge": null, "pending_user_identifier": null,
    }))
}

pub(super) async fn flow_info(
    conn: &mut PgConnection,
    flow: &Flow,
    brand: Option<Uuid>,
    next: Option<&str>,
) -> Result<Value, Decline> {
    if flow.title.contains('%') {
        return Err(Decline("templated flow title"));
    }
    let brand_background = if let Some(brand) = brand {
        let (background, locale): (String, Option<String>) = sqlx::query_as(
            "SELECT branding_default_flow_background, attributes #>> '{settings,locale}' \
             FROM authentik_brands_brand WHERE brand_uuid = $1",
        )
        .bind(brand)
        .fetch_one(conn)
        .await
        .map_err(flow_plan::db)?;
        if !matches!(locale.as_deref(), None | Some("" | "en")) {
            return Err(Decline("executor brand language"));
        }
        background
    } else {
        "/static/dist/assets/images/flow_background.jpg".to_owned()
    };
    let background = if flow.background.is_empty() {
        &brand_background
    } else {
        &flow.background
    };
    Ok(json!({
        "title": flow.title.trim(),
        "layout": flow.layout,
        "background": serde_json::from_str::<Value>(&page_load::file_url("/", background)?)
            .map_err(|_| Decline("flow background URL"))?,
        "background_themed_urls": serde_json::from_str::<Value>(&page_load::themed_urls("/", background)?)
            .map_err(|_| Decline("flow background themed URLs"))?,
        "cancel_url": cancel_url(next),
    }))
}

/// `cache_key(flow, user)` for an anonymous visitor.
fn planner_key(flow: &Flow) -> String {
    format!("goauthentik.io/flows/planner/{}#None", flow.flow_uuid)
}

pub(crate) async fn initial_get(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    throttle: impl Future<Output = ExecutorAdmission>,
) -> Result<Answer, Decline> {
    if ctx.web_path != "/"
        || req.method != "GET"
        || !req.body.is_empty()
        || drf::has_session_cookie(req.headers)
        || req.headers.contains_key(header::AUTHORIZATION)
        || req.headers.contains_key("x-authentik-outpost-token")
        || !query.contains_only(&["query"])
    {
        return Err(Decline("executor request inputs"));
    }
    let wrapped = QueryDict::parse(query.get("query").unwrap_or_default())
        .map_err(|_| Decline("executor wrapped query"))?;
    if wrapped.contains(FLOW_TOKEN) {
        return Err(Decline("executor wrapped query keys"));
    }
    drf::tenant(ctx, req).await?;
    let config = ctx.root_config.ok_or(Decline("executor cache settings"))?;
    if config.cache_timeout_flows <= 0 {
        return Err(Decline("executor cache settings"));
    }
    let session_expires = session_expires(ctx)?;
    let cache_expires = ctx
        .now
        .checked_add_signed(
            TimeDelta::try_seconds(config.cache_timeout_flows)
                .ok_or(Decline("executor cache expiry"))?,
        )
        .ok_or(Decline("executor cache expiry"))?
        .trunc_subsecs(0);
    let brand = write::brand(ctx, req).await?.map(|brand| brand.uuid);
    let (ip, user_agent) = write::client(req)?;
    // Only a cold start publishes a plan, so only it takes the planner lock:
    // with a warm cache logins must not wait for each other.
    let warm = {
        let mut conn = ctx.pool.acquire().await.map_err(flow_plan::db)?;
        let flow = flow(&mut conn).await?;
        cache::get_live_encoded(&mut conn, ctx.now, &planner_key(&flow))
            .await?
            .is_some()
    };
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    // Serialize native planners before the first snapshot read. A second
    // request waits here and sees the first request's now-warm cache.
    sqlx::query("SET LOCAL lock_timeout = '750ms'")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    let planner_lock = sqlx::query(if warm {
        "LOCK TABLE authentik_flows_flowstagebinding IN SHARE MODE"
    } else {
        "LOCK TABLE authentik_flows_flowstagebinding IN SHARE ROW EXCLUSIVE MODE"
    })
    .execute(&mut *tx)
    .await;
    if let Err(error) = planner_lock {
        if error
            .as_database_error()
            .is_some_and(|database| database.code().as_deref() == Some("55P03"))
        {
            // Django plans the flow itself, as two of its own workers would
            // during one cold start.
            return Err(Decline("planner busy"));
        }
        return Err(flow_plan::db(error));
    }
    // An admin change either precedes the snapshot or subsequently invalidates
    // the published plan. A busy configuration stays with Django.
    sqlx::query(
        "LOCK TABLE authentik_flows_flow, authentik_policies_policybinding IN SHARE MODE NOWAIT",
    )
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let flow = flow(&mut tx).await?;
    let key = planner_key(&flow);
    let cached = cache::get_live_encoded(&mut tx, ctx.now, &key).await?;
    if cached.is_some() != warm {
        return Err(Decline("planner cache changed"));
    }
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    // Django continues from the cached plan, so it must be today's plan.
    if let Some(cached) = &cached
        && !plan.is_cached_as(cached)
    {
        return Err(Decline("planner cache content"));
    }
    let info = flow_info(&mut tx, &flow, brand, wrapped.get("next")).await?;
    let challenge = identification(&mut tx, plan.initial_stage, info).await?;
    let session_key = new_session_key()?;
    let mut answer = drf::json(200, &challenge, "GET, POST, HEAD, OPTIONS");
    for (name, value) in &mut answer.headers {
        if *name == "x-frame-options" {
            "SAMEORIGIN".clone_into(value);
        }
    }
    add_session_cookie(ctx, req, &mut answer, &session_key, &user_agent, false)?;
    let plan = plan.pickle(0, Vec::new());
    let encoded_plan = STANDARD.encode(dumps(&plan));
    let data = flow_session::encode(&wrapped, Some(Vec::new()), plan);
    sqlx::query(
        "INSERT INTO authentik_core_session \
        (session_key, expires, expiring, session_data, last_ip, last_user_agent, last_used) \
        VALUES ($1,$2,true,$3,$4::inet,$5,$6)",
    )
    .bind(&session_key)
    .bind(session_expires)
    .bind(data)
    .bind(ip)
    .bind(user_agent)
    .bind(ctx.now)
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    // Prepare the session before charging Django's bucket. The cache write
    // waits until after the probe so it holds no cache writer lock while the
    // probe accesses the database.
    let mut tx = admit(tx, throttle).await?;
    if !warm
        && publish_cache(&mut tx, &key, encoded_plan, cache_expires, ctx.now)
            .await
            .is_err()
    {
        return abandon(tx, Decline("planner cache busy")).await;
    }
    commit(tx, answer).await
}

/// The identification GET of a session that already holds its plan: an
/// application sent the browser to log in, or the page was reloaded. Only
/// the wrapped query is stored anew.
pub(super) async fn resumed_get<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    mut tx: Transaction<'_, Postgres>,
    request: flow_password::SessionRequest,
    data: Vec<u8>,
    brand: Option<Uuid>,
    throttle: F,
) -> Result<Answer, Decline> {
    let origin = flow_session::Origin::read(&data)?;
    let flow = flow(&mut tx).await?;
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    let current = || plan.pickle(0, origin.context(Vec::new()));
    if !origin.is_at(&data, Vec::new(), current()) {
        return Err(Decline("identification session plan"));
    }
    let info = flow_info(&mut tx, &flow, brand, request.wrapped.get("next")).await?;
    let mut challenge = identification(&mut tx, plan.initial_stage, info).await?;
    if let Some(application) = &origin.application {
        // `CharField` strips what the serializer is given.
        let name = crate::py::strip(&application.name);
        let launch_url = match (application.meta_launch_url.as_str(), application.provider) {
            ("", Some(provider)) => core_applications::launch_url(&mut tx, provider).await?,
            (url, _) => Some(url.to_owned()),
        };
        if name.is_empty() {
            return Err(Decline("application name"));
        }
        challenge["application_pre"] = json!(name);
        if let Some(url) = launch_url.as_deref().filter(|url| !url.is_empty()) {
            challenge["application_pre_launch"] = json!(crate::py::strip(url));
        }
    }
    let mut tx = admit(tx, throttle).await?;
    let written = async {
        if flow_password::session_data(&mut tx, ctx, &request, true).await? != data {
            return Err(Decline("identification session changed"));
        }
        let data = origin.session(&request.wrapped, Vec::new(), current());
        flow_password::save_session(&mut tx, ctx, &request.key, data).await?;
        flow_password::challenge_answer(ctx, req, &challenge, &request.key, &request.agent)
    }
    .await;
    match written {
        Ok(answer) => commit(tx, answer).await,
        Err(reason) => abandon(tx, reason).await,
    }
}

pub(super) async fn publish_cache(
    conn: &mut PgConnection,
    key: &str,
    encoded_plan: String,
    expires: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), sqlx::Error> {
    // An earlier Django pre_delete reader can be waiting to write a binding.
    // Bound the cache lock so that conflict fails closed without a long wait.
    sqlx::query("SET LOCAL lock_timeout = '100ms'")
        .execute(&mut *conn)
        .await?;
    sqlx::query("LOCK TABLE django_postgres_cache_cacheentry IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO django_postgres_cache_cacheentry (cache_key,value,expires) VALUES ($1,$2,$3) \
         ON CONFLICT (cache_key) DO UPDATE SET value = EXCLUDED.value, expires = EXCLUDED.expires \
         WHERE django_postgres_cache_cacheentry.expires < $4",
    )
    .bind(cache::make_key(key))
    .bind(encoded_plan)
    .bind(expires)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Wait for the anonymous throttle before the first write. Without an
/// answer the request goes to Django, which charges its own bucket: one
/// extra debit is better than refusing a login.
pub(super) async fn admit(
    tx: Transaction<'_, Postgres>,
    throttle: impl Future<Output = ExecutorAdmission>,
) -> Result<Transaction<'_, Postgres>, Decline> {
    let reason = match throttle.await {
        ExecutorAdmission::Allowed => return Ok(tx),
        ExecutorAdmission::Throttled => Decline("executor throttle admission"),
        ExecutorAdmission::Unavailable => Decline("executor throttle unavailable"),
    };
    abandon(tx, reason).await
}

/// Roll back, releasing every lock, then leave the request to Django.
pub(super) async fn abandon<T>(
    tx: Transaction<'_, Postgres>,
    reason: Decline,
) -> Result<T, Decline> {
    // A failed rollback closes the connection, which also rolls back.
    let _ = tx.rollback().await;
    Err(reason)
}

/// Commit and answer. An error `PostgreSQL` reports means nothing was
/// written, so Django answers instead. A lost connection leaves the outcome
/// unknown: that request must not run a second time.
pub(super) async fn commit(
    tx: Transaction<'_, Postgres>,
    answer: Answer,
) -> Result<Answer, Decline> {
    match tx.commit().await {
        Ok(()) => Ok(answer),
        Err(sqlx::Error::Database(_)) => Err(Decline("commit refused")),
        Err(_) => Ok(Answer {
            status: 503,
            headers: vec![("content-type", "text/plain; charset=utf-8".to_owned())],
            body: b"Service Unavailable".to_vec(),
        }),
    }
}

pub(super) fn add_session_cookie(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    answer: &mut Answer,
    key: &str,
    user_agent: &str,
    had_cookie: bool,
) -> Result<(), Decline> {
    let settings = ctx.sessions.ok_or(Decline("executor session settings"))?;
    let secure = cookie::session_is_secure(
        session::request_is_secure(req),
        req.headers
            .get(header::HOST)
            .and_then(|host| host.to_str().ok()),
        settings.debug,
        user_agent,
    );
    let effect = cookie::session_process_response(
        &SessionResponse {
            had_cookie,
            accessed: true,
            modified: true,
            empty: false,
            session_key: Some(key),
            user_uid: None,
            expiry_age: None,
            status: answer.status,
            secure,
            web_path: ctx.web_path,
            cookie_domain: settings.cookie_domain.as_deref(),
        },
        ctx.secret_key,
        session::now_seconds(ctx),
    )
    .map_err(|_| Decline("executor session cookie"))?;
    answer.headers.extend(
        effect
            .cookies
            .into_iter()
            .map(|value| ("set-cookie", value)),
    );
    Ok(())
}
