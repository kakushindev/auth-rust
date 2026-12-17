//! `CertificateKeyPairViewSet`: reads, public RSA uploads and renames, and unreferenced deletes.
//!
//! `authentik.crypto.api`, with `filter_backends = [SecretKeyFilter,
//! OrderingFilter, SearchFilter]` over
//! `CertificateKeyPair.objects.exclude(managed=MANAGED_KEY)`.
//! `CertificateKeyPairFilter` adds `has_key` and `key_type` (method
//! filters) after the generated `name` and `managed`.

use ak_rbac::{Access, Model, Object, PkCast};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Datelike as _, Utc};
use serde::Serialize;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, Row as _, postgres::PgRow};
use uuid::Uuid;
use x509_parser::{
    der_parser::der::{Tag, parse_der_sequence},
    parse_x509_certificate,
    prelude::FromDer as _,
    public_key::RSAPublicKey,
    x509::X509Version,
};

use crate::{
    Answer, Decline,
    crud::{
        Field as WriteField, Found, Kind as WriteKind, Name, Pk, PrepareSave, PyDefault, Resource,
        Row, Spec,
    },
    drf::{self, ApiRequest, Context, User},
    filters::{self, Field, Kind, null_boolean},
    pagination::{Page, page_size},
    py::{QueryDict, UuidLookup, uuid_lookup},
    sql::{Bind, DjangoQuery},
    views::common::{django_object_filter, django_search, ordering, search_terms},
    write::{self, Audit, CharField, Data, Input, SIDE_EFFECT_MODELS},
};

const ALLOW_LIST: &str = "GET, POST, HEAD, OPTIONS";
const ALLOW_DETAIL: &str = "GET, PUT, PATCH, DELETE, HEAD, OPTIONS";
const NAME_INPUT: CharField = CharField::new(true);
const DUPLICATE_NAME: &str = "Certificate-Key Pair with this name already exists.";

const MODEL: Model<'static> = Model {
    app_label: "authentik_crypto",
    model_name: "certificatekeypair",
    ctype_app_label: "authentik_crypto",
    ctype_model: "certificatekeypair",
    pk_cast: PkCast::Uuid,
    db_table: "authentik_crypto_certificatekeypair",
    pk_column: "kp_uuid",
};

/// `authentik.crypto.apps.MANAGED_KEY`.
const MANAGED_KEY: &str = "goauthentik.io/crypto/jwt-managed";

/// `KeyType` values.
const KEY_TYPES: &[&str] = &["rsa", "ec", "dsa", "ed25519", "ed448"];

macro_rules! col {
    ($c:literal) => {
        concat!("\"authentik_crypto_certificatekeypair\".\"", $c, "\"")
    };
}

const FROM: &str = "\"authentik_crypto_certificatekeypair\"";
/// Django's select list, in model field order.
const SELECT: &str = concat!(
    col!("created"),
    ", ",
    col!("last_updated"),
    ", ",
    col!("managed"),
    ", ",
    col!("kp_uuid"),
    ", ",
    col!("name"),
    ", ",
    col!("certificate_data"),
    ", ",
    col!("key_data"),
    ", ",
    col!("key_type"),
    ", ",
    col!("cert_expiry"),
    ", ",
    col!("cert_subject"),
    ", ",
    col!("fingerprint_sha256"),
    ", ",
    col!("fingerprint_sha1"),
    ", ",
    col!("kid"),
);

/// The generated `Meta.fields` filters.
const FILTERS: &[Field] = &[
    Field {
        name: "name",
        kind: Kind::Char {
            column: col!("name"),
        },
    },
    Field {
        name: "managed",
        kind: Kind::Char {
            column: col!("managed"),
        },
    },
];

/// Readable serializer sources (method and write-only fields excluded).
const ORDERING: &[(&str, &str)] = &[
    ("pk", col!("kp_uuid")),
    ("name", col!("name")),
    ("fingerprint_sha256", col!("fingerprint_sha256")),
    ("fingerprint_sha1", col!("fingerprint_sha1")),
    ("cert_expiry", col!("cert_expiry")),
    ("cert_subject", col!("cert_subject")),
    ("key_type", col!("key_type")),
    ("managed", col!("managed")),
];

/// `CertificateKeyPairSerializer`.
#[derive(Serialize)]
struct CertificateKeyPair {
    pk: String,
    name: String,
    fingerprint_sha256: Option<String>,
    fingerprint_sha1: Option<String>,
    cert_expiry: Option<String>,
    cert_subject: Option<String>,
    private_key_available: bool,
    key_type: Option<String>,
    certificate_download_url: String,
    private_key_download_url: String,
    managed: Option<String>,
}

fn keypair(row: &PgRow) -> Result<CertificateKeyPair, Decline> {
    let db = |_| Decline("database error");
    let pk: Uuid = row.try_get(3).map_err(db)?;
    let key_data: String = row.try_get(6).map_err(db)?;
    let expiry: Option<DateTime<Utc>> = row.try_get(8).map_err(db)?;
    Ok(CertificateKeyPair {
        name: row.try_get(4).map_err(db)?,
        fingerprint_sha256: row.try_get(10).map_err(db)?,
        fingerprint_sha1: row.try_get(11).map_err(db)?,
        cert_expiry: expiry.map(drf::datetime),
        cert_subject: row.try_get(9).map_err(db)?,
        private_key_available: !key_data.is_empty(),
        key_type: row.try_get(7).map_err(db)?,
        certificate_download_url: format!(
            "/api/v3/crypto/certificatekeypairs/{pk}/view_certificate/?download"
        ),
        private_key_download_url: format!(
            "/api/v3/crypto/certificatekeypairs/{pk}/view_private_key/?download"
        ),
        managed: row.try_get(2).map_err(db)?,
        pk: pk.to_string(),
    })
}

/// `MultipleChoiceField.clean` for `key_type`: the first invalid value in
/// request order is the error.
fn key_types(query: &QueryDict) -> Result<Vec<String>, String> {
    let values = query.getlist("key_type");
    if let Some(bad) = values.iter().find(|v| !KEY_TYPES.contains(v)) {
        return Err(format!(
            "Select a valid choice. {bad} is not one of the available choices."
        ));
    }
    Ok(values.iter().map(|v| (*v).to_owned()).collect())
}

async fn filter_queryset(
    ctx: &Context<'_>,
    query: &QueryDict,
    user: &User,
    allow: &'static str,
) -> Result<Result<DjangoQuery, Answer>, Decline> {
    let mut qs = DjangoQuery::new(FROM, SELECT, &[]);
    let p = qs.bind(Bind::Text(MANAGED_KEY.to_owned()));
    qs.filter(format!(
        "NOT ({m} = {p} AND {m} IS NOT NULL)",
        m = col!("managed")
    ));
    // SecretKeyFilter → ObjectFilter, then the filterset.
    if let Err(answer) = django_object_filter(ctx, user, &MODEL, &mut qs, allow).await? {
        return Ok(Err(answer));
    }
    let (form, key_types) = match (
        filters::clean(ctx.pool, query, FILTERS).await?,
        key_types(query),
    ) {
        (Ok(form), Ok(key_types)) => (form, key_types),
        (form, key_types) => {
            let mut errors = form.err().unwrap_or_default();
            if let Err(message) = key_types {
                errors.push(("key_type", message));
            }
            return Ok(Err(drf::field_errors(&errors, allow)));
        }
    };
    form.apply(&mut qs);
    if null_boolean(query.get("has_key")) == Some(true) {
        let p = qs.bind(Bind::Text(String::new()));
        qs.filter(format!("NOT ({} = {p})", col!("key_data")));
    }
    if !key_types.is_empty() {
        let ps: Vec<String> = key_types
            .into_iter()
            .map(|v| qs.bind(Bind::Text(v)))
            .collect();
        qs.filter(format!("{} IN ({})", col!("key_type"), ps.join(", ")));
    }
    // OrderingFilter is applied at fetch time; SearchFilter last.
    let terms = match search_terms(query, allow) {
        Ok(terms) => terms,
        Err(answer) => return Ok(Err(answer)),
    };
    django_search(&mut qs, &[col!("name")], &terms);
    Ok(Ok(qs))
}

/// `GET /api/v3/crypto/certificatekeypairs/`.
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
        &[],
        &[concat!(
            "\"authentik_crypto_certificatekeypair\".\"name\"",
            " ASC"
        )],
    )?;
    let size = page_size(query, &tenant)?;
    let count = qs.count(ctx.pool).await?;
    let Some(page) = Page::choose(query, size, count)? else {
        return Ok(drf::detail(404, "Invalid page.", ALLOW_LIST));
    };
    let rows = qs.fetch(ctx.pool, &order, Some(page.slice())).await?;
    let results = rows.iter().map(keypair).collect::<Result<Vec<_>, _>>()?;
    Ok(drf::json(200, &page.response(results), ALLOW_LIST))
}

/// `GET /api/v3/crypto/certificatekeypairs/{pk}/`.
pub async fn retrieve(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    pk: &str,
) -> Result<Answer, Decline> {
    drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, ALLOW_DETAIL).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    let (uuid, row) = match lookup(ctx, query, &user, pk).await? {
        Ok(found) => found,
        Err(answer) => return Ok(answer),
    };
    let pk_text = uuid.to_string();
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
        Access::Allow => Ok(drf::json(200, &keypair(&row)?, ALLOW_DETAIL)),
        Access::NotFound => Ok(drf::detail(404, "Not found.", ALLOW_DETAIL)),
        Access::Deny => Ok(drf::permission_denied(&user, ALLOW_DETAIL)),
    }
}

async fn lookup(
    ctx: &Context<'_>,
    query: &QueryDict,
    user: &User,
    pk: &str,
) -> Result<Result<(Uuid, PgRow), Answer>, Decline> {
    let mut qs = match filter_queryset(ctx, query, user, ALLOW_DETAIL).await? {
        Ok(qs) => qs,
        Err(answer) => return Ok(Err(answer)),
    };
    let uuid = match uuid_lookup(pk).map_err(|_| Decline("pk syntax"))? {
        UuidLookup::Valid(uuid) => uuid,
        UuidLookup::Invalid => return Ok(Err(drf::detail(404, "Not found.", ALLOW_DETAIL))),
    };
    let p = qs.bind(Bind::Uuid(uuid));
    qs.filter(format!("{} = {p}", col!("kp_uuid")));
    let rows = qs.fetch(ctx.pool, &[], None).await?;
    Ok(rows
        .into_iter()
        .next()
        .map(|row| (uuid, row))
        .ok_or_else(|| {
            drf::detail(
                404,
                "No CertificateKeyPair matches the given query.",
                ALLOW_DETAIL,
            )
        }))
}

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// Look for all reverse foreign keys in the pinned schema, including
/// `OutpostModel` providers, Docker TLS configuration, and through tables.
async fn has_references(conn: &mut PgConnection, pk: Uuid) -> Result<bool, Decline> {
    // PostgreSQL quotes the schema, table, and column names. Decline on
    // unexpected targets or composite keys instead of ignoring a relation.
    let sql: String = sqlx::query_scalar(
        "SELECT 'SELECT EXISTS (' || string_agg(\
             format('SELECT 1 FROM %I.%I WHERE %I = $1', n.nspname, r.relname, a.attname), \
             ' UNION ALL ') || ')' \
         FROM pg_constraint f \
         JOIN pg_class r ON r.oid = f.conrelid \
         JOIN pg_namespace n ON n.oid = r.relnamespace \
         JOIN pg_attribute a ON a.attrelid = f.conrelid AND a.attnum = f.conkey[1] \
         JOIN pg_attribute p ON p.attrelid = f.confrelid AND p.attname = 'kp_uuid' \
         WHERE f.contype = 'f' AND f.confrelid = 'authentik_crypto_certificatekeypair'::regclass \
         HAVING bool_and(f.confkey = ARRAY[p.attnum] AND cardinality(f.conkey) = 1)",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?
    .ok_or(Decline("certificate reverse schema"))?;
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(pk)
        .fetch_one(conn)
        .await
        .map_err(db)
}

/// Name-only PATCH of an existing public RSA pair.
pub(crate) async fn partial_update(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    pk: &str,
) -> Result<Answer, Decline> {
    let data = write::json_body(req)?;
    let body: Value = serde_json::from_slice(req.body).map_err(|_| Decline("certificate body"))?;
    if !body
        .as_object()
        .is_some_and(|fields| fields.len() == 1 && fields.contains_key("name"))
    {
        return Err(Decline("certificate patch is not name-only"));
    }

    let tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, ALLOW_DETAIL).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    let (pk, row) = match lookup(ctx, query, &user, pk).await? {
        Ok(found) => found,
        Err(answer) => return Ok(answer),
    };
    let pk_text = pk.to_string();
    let object = Object {
        model: MODEL,
        pk: &pk_text,
    };
    match ak_rbac::has_object_permission(ctx.pool, user.subject(), "PATCH", &object, false)
        .await
        .map_err(|_| Decline("object permission raised"))?
    {
        Access::Allow => {}
        Access::NotFound => return Ok(drf::detail(404, "Not found.", ALLOW_DETAIL)),
        Access::Deny => return Ok(drf::permission_denied(&user, ALLOW_DETAIL)),
    }

    if !row.try_get::<&str, _>("key_data").map_err(db)?.is_empty() {
        return Err(Decline("certificate has a private key"));
    }
    let current_name: &str = row.try_get("name").map_err(db)?;
    let managed: Option<&str> = row.try_get("managed").map_err(db)?;
    let key_type: Option<&str> = row.try_get("key_type").map_err(db)?;
    if write::initial_permissions_apply(ctx, &user, SIDE_EFFECT_MODELS).await? {
        return Err(Decline("initial permissions apply"));
    }
    let (ip, user_agent) = write::client(req)?;
    let audit = Audit::new(ctx, req, &tenant, &user, &user_agent, &ip).await?;
    let mut tx = ctx.pool.begin().await.map_err(db)?;
    // Recheck the filtered fields under the row lock. FOR UPDATE also
    // conflicts with the key-share lock a concurrent foreign key needs.
    let pem: String = sqlx::query_scalar(
        "SELECT certificate_data FROM authentik_crypto_certificatekeypair \
         WHERE kp_uuid = $1 AND key_data = '' AND name = $2 \
         AND managed IS NOT DISTINCT FROM $3 AND key_type IS NOT DISTINCT FROM $4 FOR UPDATE",
    )
    .bind(pk)
    .bind(current_name)
    .bind(managed)
    .bind(key_type)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    .ok_or(Decline("certificate changed during lookup"))?;
    let metadata = PublicCertificate::parse(pem.strip_suffix('\n').unwrap_or(&pem))
        .ok_or(Decline("certificate PEM or metadata"))?;
    if has_references(&mut tx, pk).await? {
        return Err(Decline("certificate has reverse references"));
    }

    let name = match NAME_INPUT.validate(&data, "name") {
        Ok(Input::Value(name)) => name,
        Ok(Input::Absent | Input::Null) => return Err(Decline("certificate patch name")),
        Err(Ok(message)) => return Ok(drf::field_errors(&[("name", message)], ALLOW_DETAIL)),
        Err(Err(decline)) => return Err(decline),
    };
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM authentik_crypto_certificatekeypair \
         WHERE name = $1 AND kp_uuid <> $2)",
    )
    .bind(&name)
    .bind(pk)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    if taken {
        return Ok(drf::field_errors(
            &[("name", DUPLICATE_NAME.to_owned())],
            ALLOW_DETAIL,
        ));
    }

    // certificate_key_pair_pre_save derives metadata from the stored PEM.
    // With no key it leaves kid alone. Django then updates last_updated.
    let saved = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {FROM} SET name = $2, last_updated = $3, key_type = 'rsa', \
         cert_expiry = $4, cert_subject = $5, fingerprint_sha1 = $6, fingerprint_sha256 = $7 \
         WHERE kp_uuid = $1 RETURNING {SELECT}"
    )))
    .bind(pk)
    .bind(&name)
    .bind(Utc::now())
    .bind(metadata.expiry)
    .bind(metadata.subject)
    .bind(metadata.sha1)
    .bind(metadata.sha256)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    let model = write::model_dict(
        MODEL.app_label,
        MODEL.model_name,
        &Value::String(pk.simple().to_string()),
        &name,
    );
    audit
        .event(&mut tx, "model_updated", model, Utc::now())
        .await?;
    let answer = drf::json(200, &keypair(&saved)?, ALLOW_DETAIL);
    if tx.commit().await.is_err() {
        // The commit may have succeeded before the connection failed.
        return Ok(drf::detail(500, "Internal server error.", ALLOW_DETAIL));
    }
    Ok(answer)
}

struct PublicCertificate {
    subject: String,
    expiry: DateTime<Utc>,
    sha1: String,
    sha256: String,
}

impl PublicCertificate {
    /// Common RSA uploads with simple single-valued RDNs. More general PEM and
    /// distinguished names go through the pinned Python serializer.
    fn parse(pem: &str) -> Option<Self> {
        let payload = pem
            .strip_prefix("-----BEGIN CERTIFICATE-----\n")?
            .strip_suffix("\n-----END CERTIFICATE-----")?;
        let der = STANDARD.decode(payload.lines().collect::<String>()).ok()?;
        let (remaining, cert) = parse_x509_certificate(&der).ok()?;
        let public = cert.public_key();
        let signature = &cert.signature_algorithm;
        if !remaining.is_empty()
            || der_sequence_len(&der)? != 3
            || cert.version() != X509Version::V3
            || der_sequence_len(cert.tbs_certificate.as_ref())?
                != 7 + usize::from(!cert.extensions().is_empty())
            || cert.tbs_certificate.issuer_uid.is_some()
            || cert.tbs_certificate.subject_uid.is_some()
            || *signature != cert.tbs_certificate.signature
            || !matches!(
                signature.algorithm.to_id_string().as_str(),
                "1.2.840.113549.1.1.11" | "1.2.840.113549.1.1.12" | "1.2.840.113549.1.1.13"
            )
            || signature
                .parameters
                .as_ref()
                .is_some_and(|value| value.tag() != Tag::Null || !value.data.is_empty())
            || public.algorithm.algorithm.to_id_string() != "1.2.840.113549.1.1.1"
            || public
                .algorithm
                .parameters
                .as_ref()
                .is_some_and(|value| value.tag() != Tag::Null || !value.data.is_empty())
            || public.subject_public_key.unused_bits != 0
        {
            return None;
        }
        let key_der = public.subject_public_key.data.as_ref();
        let (remaining, rsa) = RSAPublicKey::from_der(key_der).ok()?;
        if !remaining.is_empty()
            || der_sequence_len(key_der)? != 2
            || rsa.key_size() < 2048
            || rsa.try_exponent().ok()? != 65_537
        {
            return None;
        }
        let mut subject = cert
            .subject()
            .iter_rdn()
            .map(|rdn| {
                let mut attributes = rdn.iter();
                let attribute = attributes.next()?;
                if attributes.next().is_some() {
                    return None;
                }
                let key = match attribute.attr_type().to_id_string().as_str() {
                    "2.5.4.3" => "CN",
                    "2.5.4.10" => "O",
                    "2.5.4.11" => "OU",
                    _ => return None,
                };
                let value = attribute.as_str().ok()?;
                if value.is_empty()
                    || value.trim() != value
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" -_.".contains(&b))
                {
                    return None;
                }
                Some(format!("{key}={value}"))
            })
            .collect::<Option<Vec<_>>>()?;
        if subject.is_empty() {
            return None;
        }
        // RFC 4514 renders the RDN sequence from leaf to root.
        subject.reverse();
        let expiry = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)?;
        if !(1_i32..=9_999_i32).contains(&expiry.year()) {
            return None;
        }
        Some(Self {
            subject: subject.join(","),
            expiry,
            sha1: fingerprint(&Sha1::digest(&der)),
            sha256: fingerprint(&Sha256::digest(&der)),
        })
    }
}

fn der_sequence_len(der: &[u8]) -> Option<usize> {
    let (remaining, parsed) = parse_der_sequence(der).ok()?;
    remaining
        .is_empty()
        .then_some(parsed.as_sequence().ok()?.len())
}

fn fingerprint(digest: &[u8]) -> String {
    let encoded = hex::encode(digest);
    (0..encoded.len())
        .step_by(2)
        .map(|offset| &encoded[offset..offset + 2])
        .collect::<Vec<_>>()
        .join(":")
}

fn public_pem(value: &str) -> Result<Option<String>, Decline> {
    PublicCertificate::parse(value)
        .map(|_| None)
        .ok_or(Decline("certificate PEM or metadata"))
}

pub(crate) struct CertificateWrites;

#[expect(
    clippy::missing_trait_methods,
    reason = "Fresh public uploads have no reverse outpost relations and deletes use the default collector"
)]
impl Resource for CertificateWrites {
    const SPEC: Spec = Spec {
        model: MODEL,
        pk: Pk::Uuid4,
        parent: None,
        fields: &[
            WriteField {
                name: "name",
                column: "name",
                kind: WriteKind::Char(NAME_INPUT),
                required: true,
                unique: Some(DUPLICATE_NAME),
            },
            WriteField {
                name: "certificate_data",
                column: "certificate_data",
                kind: WriteKind::CharWith(CharField::new(true), public_pem),
                required: true,
                unique: None,
            },
        ],
        defaults: &[("key_data", PyDefault::Text(""))],
        auto_now: &["last_updated"],
        unique_together: &[],
        audit: Some(Name::Column("name")),
        decline_keys: &["key_data"],
    };
    const ALLOW_LIST: &'static str = ALLOW_LIST;
    const ALLOW_DETAIL: &'static str = ALLOW_DETAIL;
    const PREPARE_SAVE: Option<PrepareSave> = Some(|ctx, _tenant, _user, _data, row, created| {
        Box::pin(async move {
            if !created {
                return Err(Decline("certificate update"));
            }
            let metadata = row
                .get("certificate_data")
                .and_then(Value::as_str)
                .and_then(PublicCertificate::parse)
                .ok_or(Decline("certificate PEM or metadata"))?;
            row.insert("created".into(), Value::String(ctx.now.to_rfc3339()));
            row.insert("key_type".into(), Value::String("rsa".to_owned()));
            row.insert("cert_subject".into(), Value::String(metadata.subject));
            row.insert(
                "cert_expiry".into(),
                Value::String(drf::datetime(metadata.expiry)),
            );
            row.insert("fingerprint_sha1".into(), Value::String(metadata.sha1));
            row.insert("fingerprint_sha256".into(), Value::String(metadata.sha256));
            Ok(())
        })
    });

    async fn find(
        ctx: &Context<'_>,
        query: &QueryDict,
        user: &User,
        pk: &str,
    ) -> Result<Result<Found, Answer>, Decline> {
        Ok(lookup(ctx, query, user, pk).await?.map(|(uuid, _)| Found {
            pk: uuid.to_string(),
            owner: false,
        }))
    }

    async fn render(
        conn: &mut PgConnection,
        _query: &QueryDict,
        row: &Row,
        _data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let pk = row
            .get("kp_uuid")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(Decline("certificate pk"))?;
        let saved = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} WHERE {} = $1",
            col!("kp_uuid")
        )))
        .bind(pk)
        .fetch_one(conn)
        .await
        .map_err(|_| Decline("database error"))?;
        Ok(drf::json(status, &keypair(&saved)?, allow))
    }
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::List("/api/v3/crypto/certificatekeypairs/"),
        &["GET"],
        "crypto_certificatekeypairs",
        crate::endpoint::serve!(|ctx, req, query, param| list(ctx, req, query).await),
    ),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Detail("/api/v3/crypto/certificatekeypairs/", &["generate"]),
        &["GET"],
        "crypto_certificatekeypairs",
        crate::endpoint::serve!(|ctx, req, query, param| {
            retrieve(ctx, req, query, param).await
        }),
    ),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::List("/api/v3/crypto/certificatekeypairs/"),
        &["POST"],
        "crypto_certificatekeypairs_create",
        crate::endpoint::serve!(|ctx, req, query, param| {
            crate::crud::create::<CertificateWrites>(ctx, req, query).await
        }),
    ),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Detail("/api/v3/crypto/certificatekeypairs/", &["generate"]),
        &["DELETE"],
        "crypto_certificatekeypairs_destroy",
        crate::endpoint::serve!(|ctx, req, query, param| {
            crate::crud::destroy::<CertificateWrites>(ctx, req, query, param).await
        }),
    ),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Detail("/api/v3/crypto/certificatekeypairs/", &["generate"]),
        &["PATCH"],
        "crypto_certificatekeypairs_update",
        crate::endpoint::serve!(|ctx, req, query, param| {
            partial_update(ctx, req, query, param).await
        }),
    ),
];
