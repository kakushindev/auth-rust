//! `FlowViewSet`: `list` and `retrieve` (P1).
//!
//! `authentik.flows.api.flows` on the default backends (`SearchFilter`,
//! `ObjectFilter`, `filterset_fields`, `OrderingFilter` with
//! `ordering = ["slug", "name"]`), `lookup_field = "slug"`. The queryset
//! prefetches `stages` and `policies`; their order is that of Django's
//! prefetch queries, which are reproduced verbatim (the policies' through
//! `InheritanceAutoManager`, which joins every policy subclass).
//!
//! `FlowSerializer`: `background_url()`/`background_themed_urls()` without
//! a request (an empty background is `web.path` + the default flow
//! background, with no themed URLs), `cache_count` (cache keys matching
//! `goauthentik.io/flows/planner/<pk>*`), `export_url` (`reverse`).

use ak_rbac::{Access, Model, Object, PkCast};
use serde::Serialize;
use serde_json::value::RawValue;
use sqlx::{PgPool, Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::{
    Answer, Decline, cache,
    drf::{self, ApiRequest, Context, User},
    filters::{self, Field, Kind},
    pagination::{Page, page_size},
    py::QueryDict,
    sql::{Bind, DjangoQuery},
    views::common::{django_object_filter, django_search, ordering, search_terms},
};

const ALLOW_LIST: &str = "GET, POST, HEAD, OPTIONS";
const ALLOW_DETAIL: &str = "GET, PUT, PATCH, DELETE, HEAD, OPTIONS";

pub(super) const MODEL: Model<'static> = Model {
    app_label: "authentik_flows",
    model_name: "flow",
    ctype_app_label: "authentik_flows",
    ctype_model: "flow",
    pk_cast: PkCast::Uuid,
    db_table: "authentik_flows_flow",
    pk_column: "flow_uuid",
};

macro_rules! col {
    ($c:literal) => {
        concat!("\"authentik_flows_flow\".\"", $c, "\"")
    };
}

const FROM: &str = "\"authentik_flows_flow\"";
/// Django's select list (parent first).
const SELECT: &str = concat!(
    "\"authentik_policies_policybindingmodel\".\"pbm_uuid\", ",
    "\"authentik_policies_policybindingmodel\".\"policy_engine_mode\", ",
    col!("policybindingmodel_ptr_id"),
    ", ",
    col!("flow_uuid"),
    ", ",
    col!("name"),
    ", ",
    col!("slug"),
    ", ",
    col!("title"),
    ", ",
    col!("layout"),
    ", ",
    col!("designation"),
    ", ",
    col!("background"),
    ", ",
    col!("compatibility_mode"),
    ", ",
    col!("denied_action"),
    ", ",
    col!("authentication"),
);
const JOIN_PARENT: &str = "INNER JOIN \"authentik_policies_policybindingmodel\" ON \
                           (\"authentik_flows_flow\".\"policybindingmodel_ptr_id\" = \
                           \"authentik_policies_policybindingmodel\".\"pbm_uuid\")";

const DESIGNATIONS: &[&str] = &[
    "authentication",
    "authorization",
    "invalidation",
    "enrollment",
    "unenrollment",
    "recovery",
    "stage_configuration",
];
const DENIED_ACTIONS: &[&str] = &["message_continue", "message", "continue"];

const FILTERS: &[Field] = &[
    Field {
        name: "flow_uuid",
        kind: Kind::Uuid {
            column: col!("flow_uuid"),
        },
    },
    Field {
        name: "name",
        kind: Kind::Char {
            column: col!("name"),
        },
    },
    Field {
        name: "slug",
        kind: Kind::Char {
            column: col!("slug"),
        },
    },
    Field {
        name: "designation",
        kind: Kind::Choice {
            column: col!("designation"),
            choices: DESIGNATIONS,
        },
    },
    Field {
        name: "denied_action",
        kind: Kind::Choice {
            column: col!("denied_action"),
            choices: DENIED_ACTIONS,
        },
    },
];

const SEARCH: &[&str] = &[
    col!("name"),
    col!("slug"),
    col!("designation"),
    col!("title"),
    col!("denied_action"),
];

/// Readable serializer sources that are model fields.
const ORDERING: &[(&str, &str)] = &[
    ("pk", col!("flow_uuid")),
    (
        "policybindingmodel_ptr_id",
        col!("policybindingmodel_ptr_id"),
    ),
    ("name", col!("name")),
    ("slug", col!("slug")),
    ("title", col!("title")),
    ("designation", col!("designation")),
    ("background", col!("background")),
    (
        "policy_engine_mode",
        "\"authentik_policies_policybindingmodel\".\"policy_engine_mode\"",
    ),
    ("compatibility_mode", col!("compatibility_mode")),
    ("layout", col!("layout")),
    ("denied_action", col!("denied_action")),
    ("authentication", col!("authentication")),
];
/// Many-to-many orderings duplicate rows; not reproduced.
const ORDERING_DECLINED: &[&str] = &["stages", "policies"];

const STAGES_PREFETCH: &str = "SELECT (\"authentik_flows_flowstagebinding\".\"target_id\") AS \
                               \"_prefetch_related_val_target_id\", \
                               \"authentik_flows_stage\".\"stage_uuid\", \
                               \"authentik_flows_stage\".\"name\" FROM \"authentik_flows_stage\" \
                               INNER JOIN \"authentik_flows_flowstagebinding\" ON \
                               (\"authentik_flows_stage\".\"stage_uuid\" = \
                               \"authentik_flows_flowstagebinding\".\"stage_id\") WHERE \
                               \"authentik_flows_flowstagebinding\".\"target_id\" IN";
/// Django's policy prefetch up to its `WHERE`, as captured from the
/// reference (`select_subclasses()` over every policy model).
const POLICIES_PREFETCH: &str = include_str!("sql/policy_prefetch.sql");

/// `FlowSerializer`.
#[derive(Serialize)]
struct FlowData {
    pk: String,
    policybindingmodel_ptr_id: String,
    name: String,
    slug: String,
    title: String,
    designation: String,
    background: String,
    background_url: String,
    background_themed_urls: Option<Box<RawValue>>,
    stages: Vec<String>,
    policies: Vec<String>,
    cache_count: i64,
    policy_engine_mode: String,
    compatibility_mode: bool,
    export_url: String,
    layout: String,
    denied_action: String,
    authentication: String,
}

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

fn placeholders(n: usize) -> String {
    (1..=n)
        .map(|i| format!("${i}::uuid"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `prefetch_related` of an m2m: each target's related keys, in the
/// prefetch query's row order.
async fn prefetch(
    pool: &PgPool,
    head: &str,
    targets: &[Uuid],
    key_column: usize,
) -> Result<Vec<Vec<String>>, Decline> {
    let mut out = vec![Vec::new(); targets.len()];
    if targets.is_empty() {
        return Ok(out);
    }
    let sql = format!("{} ({})", head.trim_end(), placeholders(targets.len()));
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for target in targets {
        query = query.bind(*target);
    }
    for row in query.fetch_all(pool).await.map_err(db)? {
        let target: Uuid = row.try_get(0).map_err(db)?;
        let key: Uuid = row.try_get(key_column).map_err(db)?;
        for (i, t) in targets.iter().enumerate() {
            if *t == target {
                out[i].push(key.to_string());
            }
        }
    }
    Ok(out)
}

/// A file URL for a background the static or passthrough backend serves.
fn media_url(web_path: &str, name: &str) -> Result<String, Decline> {
    if name.starts_with("/static") {
        let prefix = web_path.strip_suffix('/').unwrap_or(web_path);
        return Ok(format!("{prefix}{name}"));
    }
    if name.starts_with("fa://") || name.starts_with("http:") || name.starts_with("https://") {
        return Ok(name.to_owned());
    }
    Err(Decline("file or S3 backend URL"))
}

async fn serialize(ctx: &Context<'_>, rows: &[PgRow]) -> Result<Vec<FlowData>, Decline> {
    let flows: Vec<Uuid> = rows
        .iter()
        .map(|r| r.try_get(3))
        .collect::<Result<_, _>>()
        .map_err(db)?;
    let parents: Vec<Uuid> = rows
        .iter()
        .map(|r| r.try_get(2))
        .collect::<Result<_, _>>()
        .map_err(db)?;
    // `FlowStageBinding.target` is the flow; `PolicyBinding.target` its
    // `PolicyBindingModel`.
    let stages = prefetch(ctx.pool, STAGES_PREFETCH, &flows, 1).await?;
    let policies = prefetch(
        ctx.pool,
        &format!(
            "{} WHERE \"authentik_policies_policybinding\".\"target_id\" IN",
            POLICIES_PREFETCH.trim_end()
        ),
        &parents,
        3,
    )
    .await?;
    let web_path = ctx.web_path;
    let prefix = web_path.strip_suffix('/').unwrap_or(web_path);
    let mut out = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let text = |c: usize| -> Result<String, Decline> { row.try_get(c).map_err(db) };
        let flow = flows[i];
        let slug = text(5)?;
        if !slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Decline("slug outside reverse()'s plain characters"));
        }
        let background = text(9)?;
        let (background_url, themed) = if background.is_empty() {
            (
                format!("{prefix}/static/dist/assets/images/flow_background.jpg"),
                None,
            )
        } else if background.contains("%(theme)s") {
            let light = media_url(web_path, &background.replace("%(theme)s", "light"))?;
            let dark = media_url(web_path, &background.replace("%(theme)s", "dark"))?;
            let quote = |s: &str| serde_json::to_string(s).map_err(|_| Decline("themed URLs"));
            let themed = RawValue::from_string(format!(
                "{{\"light\":{},\"dark\":{}}}",
                quote(&light)?,
                quote(&dark)?
            ))
            .map_err(|_| Decline("themed URLs"))?;
            (media_url(web_path, &background)?, Some(themed))
        } else {
            (media_url(web_path, &background)?, None)
        };
        let cache_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM \"django_postgres_cache_cacheentry\" WHERE \"cache_key\"::text ~ $1",
        )
        .bind(cache::make_key(&format!("goauthentik.io/flows/planner/{flow}.*")))
        .fetch_one(ctx.pool)
        .await
        .map_err(db)?;
        let parent: Uuid = row.try_get(2).map_err(db)?;
        out.push(FlowData {
            pk: flow.to_string(),
            policybindingmodel_ptr_id: parent.to_string(),
            name: text(4)?,
            slug: slug.clone(),
            title: text(6)?,
            designation: text(8)?,
            background,
            background_url,
            background_themed_urls: themed,
            stages: stages[i].clone(),
            policies: policies[i].clone(),
            cache_count,
            policy_engine_mode: text(1)?,
            compatibility_mode: row.try_get(10).map_err(db)?,
            export_url: format!("{prefix}/api/v3/flows/instances/{slug}/export/"),
            layout: text(7)?,
            denied_action: text(11)?,
            authentication: text(12)?,
        });
    }
    Ok(out)
}

async fn filter_queryset(
    ctx: &Context<'_>,
    query: &QueryDict,
    user: &User,
    allow: &'static str,
) -> Result<Result<DjangoQuery, Answer>, Decline> {
    let mut qs = DjangoQuery::new(FROM, SELECT, &[]);
    let terms = match search_terms(query, allow) {
        Ok(terms) => terms,
        Err(answer) => return Ok(Err(answer)),
    };
    qs.join(JOIN_PARENT);
    django_search(&mut qs, SEARCH, &terms);
    if let Err(answer) = django_object_filter(ctx, user, &MODEL, &mut qs, allow).await? {
        return Ok(Err(answer));
    }
    match filters::clean(ctx.pool, query, FILTERS).await? {
        Ok(form) => {
            form.apply(&mut qs);
        }
        Err(errors) => return Ok(Err(drf::field_errors(&errors, allow))),
    }
    Ok(Ok(qs))
}

/// `GET /api/v3/flows/instances/`.
pub async fn list(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
) -> Result<Answer, Decline> {
    let tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, ALLOW_LIST).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    if !user.is_authenticated() {
        return Ok(drf::permission_denied(&user, ALLOW_LIST));
    }
    let qs = match filter_queryset(ctx, query, &user, ALLOW_LIST).await? {
        Ok(qs) => qs,
        Err(answer) => return Ok(answer),
    };
    let order = ordering(
        query,
        ORDERING,
        ORDERING_DECLINED,
        &[
            concat!("\"authentik_flows_flow\".\"slug\"", " ASC"),
            concat!("\"authentik_flows_flow\".\"name\"", " ASC"),
        ],
    )?;
    let size = page_size(query, &tenant)?;
    let count = qs.count(ctx.pool).await?;
    let Some(page) = Page::choose(query, size, count)? else {
        return Ok(drf::detail(404, "Invalid page.", ALLOW_LIST));
    };
    let rows = qs.fetch(ctx.pool, &order, Some(page.slice())).await?;
    let results = serialize(ctx, &rows).await?;
    Ok(drf::json(200, &page.response(results), ALLOW_LIST))
}

/// `GET /api/v3/flows/instances/{slug}/`.
pub async fn retrieve(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    slug: &str,
) -> Result<Answer, Decline> {
    drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, ALLOW_DETAIL).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    let mut qs = match filter_queryset(ctx, query, &user, ALLOW_DETAIL).await? {
        Ok(qs) => qs,
        Err(answer) => return Ok(answer),
    };
    if slug.contains('\0') {
        return Err(Decline("NUL in lookup"));
    }
    let p = qs.bind(Bind::Text(slug.to_owned()));
    qs.filter(format!("{} = {p}", col!("slug")));
    let rows = qs.fetch(ctx.pool, &[], None).await?;
    match rows.len() {
        0 => {
            return Ok(drf::detail(
                404,
                "No Flow matches the given query.",
                ALLOW_DETAIL,
            ));
        }
        1 => {}
        _ => return Err(Decline("multiple objects")),
    }
    let pk: Uuid = rows[0].try_get(3).map_err(db)?;
    let pk_text = pk.to_string();
    let access = ak_rbac::has_object_permission(
        ctx.pool,
        user.subject(),
        "GET",
        &Object {
            model: MODEL,
            pk: &pk_text,
        },
        false,
    )
    .await
    .map_err(|_| Decline("object permission raised"))?;
    match access {
        Access::Allow => {
            let mut one = serialize(ctx, &rows).await?;
            Ok(drf::json(
                200,
                &one.pop().ok_or(Decline("database error"))?,
                ALLOW_DETAIL,
            ))
        }
        Access::NotFound => Ok(drf::detail(404, "Not found.", ALLOW_DETAIL)),
        Access::Deny => Ok(drf::permission_denied(&user, ALLOW_DETAIL)),
    }
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::List("/api/v3/flows/instances/"),
        &["GET"],
        "flows_instances",
        crate::endpoint::serve!(|ctx, req, query, param| list(ctx, req, query).await),
    ),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Detail(
            "/api/v3/flows/instances/",
            &["cache_info", "cache_clear", "import"],
        ),
        &["GET"],
        "flows_instances",
        crate::endpoint::serve!(|ctx, req, query, param| {
            retrieve(ctx, req, query, param).await
        }),
    ),
];
