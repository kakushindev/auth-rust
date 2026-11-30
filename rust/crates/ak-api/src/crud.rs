//! Generic `ModelViewSet` writes (M8).
//!
//! A viewset describes its model and its serializer's writable fields
//! ([`Spec`]), and how `get_object()` finds a row and what the response
//! holds ([`Resource`]). [`create`], [`update`] and [`destroy`] then run
//! DRF's and Django's steps in their order:
//!
//! 1. the tenant, authentication, and `has_permission`, or `get_object()`
//!    with the object permission;
//! 2. `ORJSONParser` and the fields' validation, every error reported in
//!    field order;
//! 3. `InitialPermissionsMiddleware`'s check, declined when it would
//!    assign anything;
//! 4. one transaction: `save()` (an INSERT, or an UPDATE of every column
//!    with the values `get_object()` read), `AuditMiddleware`'s event,
//!    then each many-to-many `set()` and the response serializer;
//! 5. for a delete, the collector's related rows ([`Resource::collect`]):
//!    their events, then the instance's, then the deletes.
//!
//! Porting a viewset's writes:
//! 1. Write its [`Spec`]: the writable fields in the serializer's order,
//!    each field's DRF kwargs (from `ModelSerializer`'s field mapping),
//!    unique validators and messages, and whether the model is audited.
//! 2. Implement [`Resource`]: `find` reuses the read view's
//!    `filter_queryset` and lookup; `render` reuses its serializer.
//!    `collect` lists what Django's collector deletes with a row.
//! 3. Route its methods in `lib.rs`, add a case group to
//!    `tests/writes/write_diff.py`, and iterate with
//!    `tests/writes/quick.sh <group>`.
//!
//! A serializer with a `validate()`, a custom `create`/`update`, nested
//! writes or field kinds missing here needs those added first, or stays
//! with Django.
//!
//! Rows travel as `to_jsonb(row)`: a save writes every column through
//! `jsonb_populate_record`, so the values Django would write back are the
//! ones it read, of any column type, without per-table code. A create sets
//! the key and the validated fields; every other column is NULL, which is
//! only right for a model whose other fields default to `None`.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Mutex, OnceLock},
};

use ak_auth::python::PyValue;
use ak_rbac::{Access, Model, Object, PkCast};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Postgres, Transaction};

use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context, Tenant, User},
    py::{PyInt, QueryDict, UuidLookup, int4, py_int, uuid_lookup},
    pyset::{IntSet, UuidSet},
    write::{
        Audit, CharField, Data, FieldError, Input, SIDE_EFFECT_MODELS, boolean_field, client,
        field_errors, initial_permissions_apply, json_body, model_dict, no_content,
    },
};

/// A row as `to_jsonb(row)` renders it: column name → value.
pub(crate) type Row = Map<String, Value>;

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// How a created row gets its primary key.
#[derive(Clone, Copy)]
pub(crate) enum Pk {
    /// `UUIDField(default=uuid4)`.
    Uuid4,
    /// An `AutoField`: the column's sequence.
    Serial,
}

/// A many-to-many field's auto-created through table.
pub(crate) struct Through {
    pub table: &'static str,
    /// The column pointing at the instance.
    pub source: &'static str,
    /// The column pointing at the related row.
    pub target: &'static str,
}

/// A writable serializer field.
pub(crate) enum Kind {
    Char(CharField),
    /// A `CharField` with one more validator (a model field's), which runs
    /// with the unique and length validators on a non-blank value.
    CharWith(CharField, Validator),
    Bool,
    /// `ChoiceField` (`allow_blank=False`, `allow_null=False`) over these
    /// values, each its own `str()`.
    Choice(&'static [&'static str]),
    /// authentik's `JSONDictField` (`ModelSerializer` maps every model
    /// `JSONField` to it; `allow_null=False`): a JSON object, by `is_dict`.
    Json,
    /// `PrimaryKeyRelatedField` to a model with a UUID primary key;
    /// `null` is the model field's (`allow_null`).
    ForeignUuid {
        table: &'static str,
        column: &'static str,
        null: bool,
    },
    /// Non-null `PrimaryKeyRelatedField` to an integer primary key.
    ForeignInt {
        table: &'static str,
        column: &'static str,
    },
    NullableDateTime,
    /// `ManyRelatedField` of `PrimaryKeyRelatedField`s to an integer
    /// primary key.
    ManyInt {
        table: &'static str,
        column: &'static str,
        through: Through,
    },
    /// `ManyRelatedField` of `PrimaryKeyRelatedField`s to a UUID primary
    /// key.
    ManyUuid {
        table: &'static str,
        column: &'static str,
        through: Through,
    },
}

/// A Django validator on a string: its message, or `None` when it passes.
pub(crate) type Validator = fn(&str) -> Result<Option<String>, Decline>;

pub(crate) struct Field {
    /// The serializer field.
    pub name: &'static str,
    /// The model column (unused for a many-to-many field).
    pub column: &'static str,
    pub kind: Kind,
    /// Required on create and PUT (`required=False` fields never are).
    pub required: bool,
    /// The `UniqueValidator`'s message.
    pub unique: Option<&'static str>,
}

/// `model_to_dict(instance)["name"]`.
pub(crate) enum Name {
    /// The instance's `name` attribute.
    Column(&'static str),
    /// `cleanse_str(instance)`: the model's `__str__` on the saved row.
    Fn(fn(&Row) -> Result<String, Decline>),
}

/// A Python default for a column a create leaves out.
#[derive(Clone, Copy)]
pub(crate) enum PyDefault {
    Text(&'static str),
    Bool(bool),
    EmptyObject,
}

impl PyDefault {
    fn value(self) -> Value {
        match self {
            Self::Text(text) => Value::String(text.to_owned()),
            Self::Bool(b) => Value::Bool(b),
            Self::EmptyObject => Value::Object(Map::new()),
        }
    }
}

/// A multi-table inheritance parent (`_save_parents`): saved before the
/// child, deleted after it. Its fields are not writable here, and its model
/// is one `AuditMiddleware` ignores (authentik's parents are all
/// `excluded_models()`), so it gets no event.
pub(crate) struct Parent {
    pub table: &'static str,
    pub pk_column: &'static str,
    pub defaults: &'static [(&'static str, PyDefault)],
}

/// `UniqueTogetherValidator` for these `(serializer field, column)`s.
pub(crate) struct UniqueTogether {
    pub fields: &'static [(&'static str, &'static str)],
}

/// A model and its serializer's writable fields, in declaration order.
pub(crate) struct Spec {
    pub model: Model<'static>,
    pub pk: Pk,
    pub parent: Option<Parent>,
    pub fields: &'static [Field],
    pub defaults: &'static [(&'static str, PyDefault)],
    pub unique_together: &'static [UniqueTogether],
    /// `None` for `AuditMiddleware`'s ignored models.
    pub audit: Option<Name>,
    /// Serializer fields whose write is not reproduced: their presence
    /// declines.
    pub decline_keys: &'static [&'static str],
    /// `DateTimeField(auto_now=True)` columns: `pre_save` sets them to
    /// `timezone.now()` on every save.
    pub auto_now: &'static [&'static str],
}

/// What `get_object()` found before the object permission.
pub(crate) struct Found {
    /// `str(obj.pk)`.
    pub pk: String,
    /// The `owner_field` holds the requesting user.
    pub owner: bool,
}

/// Rows the collector deletes with the instance, in its order.
#[derive(Default)]
pub(crate) struct Collected {
    /// `model_to_dict` of every instance that gets a `pre_delete` event,
    /// sent before the instance's own.
    pub events: Vec<Value>,
    /// `(table, ids)`, deleted in this order before the instance.
    pub deletes: Vec<(&'static str, DeleteIds)>,
}

pub(crate) enum DeleteIds {
    Int(Vec<i32>),
    Uuid {
        column: &'static str,
        ids: Vec<uuid::Uuid>,
    },
}

impl From<Vec<i32>> for DeleteIds {
    fn from(ids: Vec<i32>) -> Self {
        Self::Int(ids)
    }
}

pub(crate) type AdmitData = fn(&User, &QueryDict, &Data, Option<&Row>) -> Result<(), Decline>;

pub(crate) type PrepareSave =
    for<'a> fn(
        &'a Context<'a>,
        &'a Tenant,
        &'a User,
        &'a Data,
        &'a mut Row,
        bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), Decline>> + Send + 'a>>;

/// A viewset served by this module.
pub(crate) trait Resource {
    const SPEC: Spec;
    const ALLOW_LIST: &'static str;
    const ALLOW_DETAIL: &'static str;
    const SUPERUSER_ONLY: bool = false;
    /// Columns owned by other write paths, kept in the database on update.
    const UPDATE_EXCLUDED_COLUMNS: &'static [&'static str] = &[];
    /// Request shapes that need Django even when they contain invalid fields.
    const ADMIT_DATA: Option<AdmitData> = None;
    /// Request-dependent defaults on validated columns, before merging a saved row.
    const PREPARE_SAVE: Option<PrepareSave> = None;

    /// `get_object()` up to the object permission: the list's filters and
    /// the lookup, or their 404.
    async fn find(
        ctx: &Context<'_>,
        query: &QueryDict,
        user: &User,
        pk: &str,
    ) -> Result<Result<Found, Answer>, Decline>;

    /// The serializer's output for the saved row, on the write's connection.
    /// `data` is the request's (after a create or update, a field the request
    /// set renders from it, as Django's in-memory instance does). `query` is
    /// the request's, for serializers that read it (`GroupSerializer`'s
    /// `include_*`).
    async fn render(
        conn: &mut PgConnection,
        query: &QueryDict,
        row: &Row,
        data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline>;

    /// `post_save` receivers connected before `AuditMiddleware`'s (at app
    /// load), run on the write's connection after the row is saved.
    async fn post_save(
        _ctx: &Context<'_>,
        _conn: &mut PgConnection,
        _row: &Row,
    ) -> Result<(), Decline> {
        Ok(())
    }

    /// `validate_<field>(value)` of a many-to-many field: its message, or
    /// `None`.
    async fn validate_many(
        _ctx: &Context<'_>,
        _user: &User,
        _field: &'static str,
        _ids: &Ids,
        _current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        Ok(None)
    }

    /// Writes the many-to-many fields itself (signals, custom through
    /// models), in place of [`set_m2m`] for each: `true` when it did.
    /// `m2m` holds the request's fields in serializer order.
    async fn set_relations(
        _ctx: &Context<'_>,
        _session: &mut Session<'_>,
        _row: &Row,
        _m2m: &[(&'static Through, Ids)],
        _created: bool,
        _partial: bool,
    ) -> Result<bool, Decline> {
        Ok(false)
    }

    /// The rows deleted with `row`.
    async fn collect(_ctx: &Context<'_>, _row: &Row) -> Result<Collected, Decline> {
        Ok(Collected::default())
    }

    /// `Serializer.validate(attrs)` on the validated columns (`attrs` holds
    /// only what the request set; `current` is `self.instance`): its errors
    /// as `(field, message)`.
    async fn validate_attrs(
        _ctx: &Context<'_>,
        _valid: &Valid,
        _current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        Ok(None)
    }

    /// `validate_<field>(value)` after the field's own validation: its
    /// message, or `None`. `value` is the column value as JSON.
    async fn validate_field(
        _ctx: &Context<'_>,
        _user: &User,
        _field: &'static str,
        _value: &Value,
        _current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        Ok(None)
    }
}

/// A table's columns in `attnum` order, read once per process.
async fn columns(conn: &mut PgConnection, table: &'static str) -> Result<Vec<String>, Decline> {
    static CACHE: OnceLock<Mutex<HashMap<&'static str, Vec<String>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Mutex::default);
    if let Some(columns) = cache.lock().map_err(|_| Decline("lock"))?.get(table) {
        return Ok(columns.clone());
    }
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT attname::text FROM pg_attribute WHERE attrelid = $1::regclass AND attnum > 0 \
         AND NOT attisdropped ORDER BY attnum",
    )
    .bind(table)
    .fetch_all(conn)
    .await
    .map_err(db)?;
    if columns.is_empty() {
        return Err(Decline("no columns"));
    }
    cache
        .lock()
        .map_err(|_| Decline("lock"))?
        .insert(table, columns.clone());
    Ok(columns)
}

fn quoted(columns: &[String]) -> String {
    columns
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

fn row(value: Option<Value>) -> Result<Option<Row>, Decline> {
    match value {
        None => Ok(None),
        Some(Value::Object(row)) => Ok(Some(row)),
        Some(_) => Err(Decline("row shape")),
    }
}

/// The row `pk` identifies: `to_jsonb` of it.
async fn load(
    ctx: &Context<'_>,
    table: &str,
    pk_column: &str,
    pk: &str,
) -> Result<Option<Row>, Decline> {
    let value: Option<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT to_jsonb(x) FROM \"{table}\" AS x WHERE x.\"{pk_column}\" = (SELECT \
         \"{pk_column}\" FROM jsonb_populate_record(NULL::\"{table}\", $1))"
    )))
    .bind(json!({ pk_column: pk }))
    .fetch_optional(ctx.pool)
    .await
    .map_err(db)?;
    row(value)
}

/// Django's INSERT: every column but an `AutoField`, from `values`.
async fn insert(
    conn: &mut PgConnection,
    (table, pk_column): (&'static str, &str),
    serial: bool,
    values: &Row,
) -> Result<Row, Decline> {
    let mut cols = columns(conn, table).await?;
    if serial {
        cols.retain(|c| c != pk_column);
    }
    let cols = quoted(&cols);
    let value: Option<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO \"{table}\" AS x ({cols}) SELECT {cols} FROM \
         jsonb_populate_record(NULL::\"{table}\", $1) RETURNING to_jsonb(x)"
    )))
    .bind(Value::Object(values.clone()))
    .fetch_optional(conn)
    .await
    .map_err(db)?;
    row(value)?.ok_or(Decline("insert returned nothing"))
}

/// `save()` on an existing row: an UPDATE of every column but the key.
/// A table with no other column is not updated (`_save_table` skips it).
async fn update_row(
    conn: &mut PgConnection,
    (table, pk_column): (&'static str, &str),
    values: &Row,
    excluded: &[&str],
) -> Result<Option<Row>, Decline> {
    let mut cols = columns(conn, table).await?;
    cols.retain(|c| c != pk_column && !excluded.contains(&c.as_str()));
    if cols.is_empty() {
        return Ok(Some(values.clone()));
    }
    let cols = quoted(&cols);
    let value: Option<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "UPDATE \"{table}\" AS x SET ({cols}) = (SELECT {cols} FROM \
         jsonb_populate_record(NULL::\"{table}\", $1)) WHERE x.\"{pk_column}\" = (SELECT \
         \"{pk_column}\" FROM jsonb_populate_record(NULL::\"{table}\", $1)) RETURNING \
         to_jsonb(x)"
    )))
    .bind(Value::Object(values.clone()))
    .fetch_optional(conn)
    .await
    .map_err(db)?;
    row(value)
}

/// `DELETE … WHERE id IN (…)` for a collected batch.
pub(crate) async fn delete_ids(
    conn: &mut PgConnection,
    table: &str,
    ids: &[i32],
) -> Result<(), Decline> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM \"{table}\" WHERE \"{table}\".\"id\" = ANY($1)"
    )))
    .bind(ids)
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(())
}

/// The collector's delete of the instance (or a parent) by primary key.
async fn delete_row(
    conn: &mut PgConnection,
    (table, pk_column): (&str, &str),
    row: Row,
) -> Result<(), Decline> {
    let deleted = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM \"{table}\" WHERE \"{table}\".\"{pk_column}\" IN (SELECT \"{pk_column}\" \
         FROM jsonb_populate_record(NULL::\"{table}\", $1))"
    )))
    .bind(Value::Object(row))
    .execute(conn)
    .await
    .map_err(db)?;
    if deleted.rows_affected() == 1 {
        Ok(())
    } else {
        Err(Decline("row gone"))
    }
}

/// `str(value)` of a JSON key as `to_jsonb` renders it.
fn pk_text(value: &Value) -> Result<String, Decline> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        _ => Err(Decline("pk shape")),
    }
}

/// `model_to_dict(instance)`.
pub(crate) fn audit_model(spec: &Spec, row: &Row) -> Result<Option<Value>, Decline> {
    let Some(name) = &spec.audit else {
        return Ok(None);
    };
    let name = match name {
        Name::Column(column) => row
            .get(*column)
            .and_then(Value::as_str)
            .ok_or(Decline("audit name"))?
            .to_owned(),
        Name::Fn(name) => name(row)?.replace('\0', ""),
    };
    let pk = row.get(spec.model.pk_column).ok_or(Decline("pk"))?;
    // `model_to_dict` gives a UUID as its hex.
    let pk = match spec.model.pk_cast {
        PkCast::Uuid => json!(
            uuid::Uuid::parse_str(pk.as_str().ok_or(Decline("pk"))?)
                .map_err(|_| Decline("pk"))?
                .simple()
                .to_string()
        ),
        PkCast::Bigint => pk.clone(),
    };
    Ok(Some(model_dict(
        spec.model.app_label,
        spec.model.model_name,
        &pk,
        &name,
    )))
}

fn incorrect_type(type_name: &str) -> String {
    format!("Incorrect type. Expected pk value, received {type_name}.")
}

fn does_not_exist(raw: &str) -> String {
    format!("Invalid pk \"{raw}\" - object does not exist.")
}

/// A related row's key, for the existence lookup.
enum Key {
    Uuid(uuid::Uuid),
    Int(i32),
}

async fn exists(
    ctx: &Context<'_>,
    table: &str,
    column: &str,
    key: Key,
) -> Result<bool, FieldError> {
    let sql = format!("SELECT EXISTS (SELECT 1 FROM \"{table}\" WHERE \"{column}\" = $1)");
    let query = sqlx::query_scalar(sqlx::AssertSqlSafe(sql));
    let query = match key {
        Key::Uuid(uuid) => query.bind(uuid),
        Key::Int(id) => query.bind(id),
    };
    query.fetch_one(ctx.pool).await.map_err(|e| Err(db(e)))
}

/// `PrimaryKeyRelatedField.to_internal_value` for a UUID primary key, as
/// `UUIDField.to_python` reads the value.
async fn pk_uuid(
    ctx: &Context<'_>,
    table: &str,
    column: &str,
    value: &PyValue,
) -> Result<uuid::Uuid, FieldError> {
    let (uuid, raw) = match value {
        PyValue::Bool(_) => return Err(Ok(incorrect_type("bool"))),
        // `uuid.UUID(int=…)`; JSON integers are canonical except `-0`.
        PyValue::Int(digits) => match digits.parse::<u128>() {
            Ok(n) if digits != "-0" => (uuid::Uuid::from_u128(n), digits.clone()),
            _ if digits.starts_with('-') && digits != "-0" => {
                return Err(Ok(format!("\u{201c}{digits}\u{201d} is not a valid UUID.")));
            }
            _ => return Err(Err(Decline("uuid integer"))),
        },
        PyValue::Str(s) => {
            let raw = s.to_string_lossless().ok_or(Err(Decline("surrogate")))?;
            match uuid_lookup(&raw).map_err(|_| Err(Decline("uuid syntax")))? {
                UuidLookup::Valid(uuid) => (uuid, raw),
                UuidLookup::Invalid => {
                    return Err(Ok(format!("\u{201c}{raw}\u{201d} is not a valid UUID.")));
                }
            }
        }
        // `str()` of these in Django's message is not reproduced.
        _ => return Err(Err(Decline("uuid value"))),
    };
    if exists(ctx, table, column, Key::Uuid(uuid)).await? {
        Ok(uuid)
    } else {
        Err(Ok(does_not_exist(&raw)))
    }
}

/// `PrimaryKeyRelatedField.to_internal_value` for an integer primary key,
/// as `IntegerField.get_prep_value` (`int(value)`) reads the value.
async fn pk_int(
    ctx: &Context<'_>,
    table: &str,
    column: &str,
    value: &PyValue,
) -> Result<i32, FieldError> {
    let (id, raw) = match value {
        PyValue::Bool(_) => return Err(Ok(incorrect_type("bool"))),
        // `get(pk=None)` is an `IS NULL` lookup: nothing matches.
        PyValue::None => return Err(Ok(does_not_exist("None"))),
        PyValue::List(_) => return Err(Ok(incorrect_type("list"))),
        PyValue::Dict(_) => return Err(Ok(incorrect_type("dict"))),
        // `int(1.5)` truncates; not reproduced.
        PyValue::Float(_) => return Err(Err(Decline("pk float"))),
        // `-0` is the integer 0, which Django's message prints as `0`.
        PyValue::Int(digits) if digits == "-0" => return Err(Err(Decline("pk -0"))),
        PyValue::Int(digits) => {
            let parsed = py_int(digits).map_err(|_| Err(Decline("pk digits")))?;
            (parsed.and_then(int4), digits.clone())
        }
        PyValue::Str(s) => {
            let raw = s.to_string_lossless().ok_or(Err(Decline("surrogate")))?;
            // Python's `int()` takes whitespace, `+` and underscores too.
            if !raw.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                return match py_int(&raw) {
                    Ok(None) => Err(Ok(incorrect_type("str"))),
                    _ => Err(Err(Decline("int syntax"))),
                };
            }
            match py_int(&raw).map_err(|_| Err(Decline("pk digits")))? {
                None => return Err(Ok(incorrect_type("str"))),
                Some(PyInt::Big { .. }) => (None, raw),
                Some(value) => (int4(value), raw),
            }
        }
    };
    // Out of the column's range: Django's lookup matches nothing.
    let Some(id) = id else {
        return Err(Ok(does_not_exist(&raw)));
    };
    if exists(ctx, table, column, Key::Int(id)).await? {
        Ok(id)
    } else {
        Err(Ok(does_not_exist(&raw)))
    }
}

/// `ManyRelatedField.to_internal_value`: the first bad item is the error.
async fn many_int(
    ctx: &Context<'_>,
    table: &str,
    column: &str,
    value: &PyValue,
) -> Result<Vec<i32>, FieldError> {
    let not_a_list = |t: &str| {
        Err(Ok(format!(
            "Expected a list of items but got type \"{t}\"."
        )))
    };
    let items = match value {
        PyValue::List(items) => items,
        PyValue::Str(_) => return not_a_list("str"),
        PyValue::Int(_) => return not_a_list("int"),
        PyValue::Bool(_) => return not_a_list("bool"),
        PyValue::Float(_) => return not_a_list("float"),
        PyValue::None => return Err(Ok("This field may not be null.".into())),
        // A dict iterates its keys.
        PyValue::Dict(_) => return Err(Err(Decline("many dict"))),
    };
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        ids.push(pk_int(ctx, table, column, item).await?);
    }
    Ok(ids)
}

/// `ManyRelatedField.to_internal_value` over UUID keys: the first bad item
/// is the error.
async fn many_uuid(
    ctx: &Context<'_>,
    table: &str,
    column: &str,
    value: &PyValue,
) -> Result<Vec<uuid::Uuid>, FieldError> {
    let not_a_list = |t: &str| {
        Err(Ok(format!(
            "Expected a list of items but got type \"{t}\"."
        )))
    };
    let items = match value {
        PyValue::List(items) => items,
        PyValue::Str(_) => return not_a_list("str"),
        PyValue::Int(_) => return not_a_list("int"),
        PyValue::Bool(_) => return not_a_list("bool"),
        PyValue::Float(_) => return not_a_list("float"),
        PyValue::None => return Err(Ok("This field may not be null.".into())),
        // A dict iterates its keys.
        PyValue::Dict(_) => return Err(Err(Decline("many dict"))),
    };
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        ids.push(pk_uuid(ctx, table, column, item).await?);
    }
    Ok(ids)
}

/// `ChoiceField.to_internal_value`: `str(data)` among the choices, or
/// `invalid_choice` with `str(data)`. Values whose `str()` is not
/// reproduced (floats, lists, dicts) decline.
fn choice(choices: &[&str], value: &PyValue) -> Result<String, FieldError> {
    let text = match value {
        PyValue::Str(s) => s.to_string_lossless().ok_or(Err(Decline("surrogate")))?,
        // orjson reads `-0` as the integer 0.
        PyValue::Int(digits) if digits == "-0" => return Err(Err(Decline("choice -0"))),
        PyValue::Int(digits) => digits.clone(),
        PyValue::Bool(true) => "True".to_owned(),
        PyValue::Bool(false) => "False".to_owned(),
        PyValue::None => return Err(Ok("This field may not be null.".into())),
        PyValue::Float(_) | PyValue::List(_) | PyValue::Dict(_) => {
            return Err(Err(Decline("choice str()")));
        }
    };
    if choices.contains(&text.as_str()) {
        Ok(text)
    } else {
        Err(Ok(format!("\"{text}\" is not a valid choice.")))
    }
}

/// `JSONField.to_internal_value`, then what `jsonb` stores: floats (whose
/// `json.dumps` text is not reproduced) and NUL characters (`jsonb` refuses
/// them: Django's 500) decline.
fn json_value(value: &PyValue) -> Result<Value, Decline> {
    let text = |s: &ak_auth::python::PyStr| -> Result<String, Decline> {
        let text = s.to_string_lossless().ok_or(Decline("surrogate"))?;
        if text.contains('\0') {
            return Err(Decline("NUL in JSON"));
        }
        Ok(text)
    };
    Ok(match value {
        PyValue::None => Value::Null,
        PyValue::Bool(b) => Value::Bool(*b),
        PyValue::Int(digits) => {
            if let Ok(n) = digits.parse::<i64>() {
                Value::from(n)
            } else {
                Value::from(digits.parse::<u64>().map_err(|_| Decline("JSON integer"))?)
            }
        }
        PyValue::Float(_) => return Err(Decline("JSON float")),
        PyValue::Str(s) => Value::String(text(s)?),
        PyValue::List(items) => {
            Value::Array(items.iter().map(json_value).collect::<Result<_, _>>()?)
        }
        PyValue::Dict(items) => {
            let mut map = Map::new();
            // Later duplicates win, as in the dict orjson builds.
            for (k, v) in items {
                map.insert(text(k)?, json_value(v)?);
            }
            Value::Object(map)
        }
    })
}

/// JSON text of a request value in its own key order, for
/// `json::render_jsonb` to render as Django's in-memory value. Duplicate
/// keys (which `json.loads` merges in place) and floats decline.
pub(crate) fn py_json_text(value: &PyValue) -> Result<String, Decline> {
    let string = |s: &ak_auth::python::PyStr| -> Result<String, Decline> {
        let text = s.to_string_lossless().ok_or(Decline("surrogate"))?;
        serde_json::to_string(&text).map_err(|_| Decline("JSON text"))
    };
    Ok(match value {
        PyValue::None => "null".to_owned(),
        PyValue::Bool(b) => b.to_string(),
        PyValue::Int(digits) => digits.clone(),
        PyValue::Float(_) => return Err(Decline("JSON float")),
        PyValue::Str(s) => string(s)?,
        PyValue::List(items) => format!(
            "[{}]",
            items
                .iter()
                .map(py_json_text)
                .collect::<Result<Vec<_>, _>>()?
                .join(",")
        ),
        PyValue::Dict(items) => {
            let mut seen = std::collections::HashSet::new();
            let mut parts = Vec::with_capacity(items.len());
            for (k, v) in items {
                let key = string(k)?;
                if !seen.insert(key.clone()) {
                    return Err(Decline("duplicate JSON key"));
                }
                parts.push(format!("{key}:{}", py_json_text(v)?));
            }
            format!("{{{}}}", parts.join(","))
        }
    })
}

/// `UniqueTogetherValidator`: another row holds the same values.
async fn taken_together(
    ctx: &Context<'_>,
    spec: &Spec,
    columns: &[&str],
    values: &Row,
    except: Option<&str>,
) -> Result<bool, Decline> {
    let Model {
        db_table: table,
        pk_column,
        ..
    } = spec.model;
    let cols = columns
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM \"{table}\" WHERE ({cols}) = (SELECT {cols} FROM \
         jsonb_populate_record(NULL::\"{table}\", $1)) AND \"{pk_column}\"::text IS DISTINCT \
         FROM $2)"
    )))
    .bind(Value::Object(values.clone()))
    .bind(except)
    .fetch_one(ctx.pool)
    .await
    .map_err(db)
}

/// Single-column foreign keys pointing at a table: `(table, column,
/// referenced column)`.
type References = Vec<(String, String, String)>;

/// The foreign keys pointing at `table`, read once per process.
async fn references(ctx: &Context<'_>, table: &'static str) -> Result<References, Decline> {
    static CACHE: OnceLock<Mutex<HashMap<&'static str, References>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Mutex::default);
    if let Some(refs) = cache.lock().map_err(|_| Decline("lock"))?.get(table) {
        return Ok(refs.clone());
    }
    let refs: References = sqlx::query_as(
        "SELECT c.conrelid::regclass::text, a.attname::text, af.attname::text FROM \
         pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = \
         c.conkey[1] JOIN pg_attribute af ON af.attrelid = c.confrelid AND af.attnum = \
         c.confkey[1] WHERE c.contype = 'f' AND c.confrelid = $1::regclass AND \
         cardinality(c.conkey) = 1",
    )
    .bind(table)
    .fetch_all(ctx.pool)
    .await
    .map_err(db)?;
    cache
        .lock()
        .map_err(|_| Decline("lock"))?
        .insert(table, refs.clone());
    Ok(refs)
}

/// Whether a row of a table the collector does not handle points at `row`:
/// Django would cascade to it, protect it or null it, none of which is
/// reproduced, so the delete declines.
async fn referenced_elsewhere(
    ctx: &Context<'_>,
    (table, pk_column): (&'static str, &str),
    row: &Row,
    handled: &[&str],
) -> Result<bool, Decline> {
    for (from, column, target) in references(ctx, table).await? {
        if handled.contains(&from.as_str()) {
            continue;
        }
        let found: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM \"{from}\" WHERE \"{column}\" = (SELECT x.\"{target}\" \
             FROM \"{table}\" x WHERE x.\"{pk_column}\" = (SELECT \"{pk_column}\" FROM \
             jsonb_populate_record(NULL::\"{table}\", $1))))"
        )))
        .bind(Value::Object(row.clone()))
        .fetch_one(ctx.pool)
        .await
        .map_err(db)?;
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A many-to-many field's validated ids, in the request's order.
pub(crate) enum Ids {
    Int(Vec<i32>),
    Uuid(Vec<uuid::Uuid>),
}

impl Ids {
    /// The related key's SQL type.
    pub(crate) fn sql_type(&self) -> &'static str {
        match self {
            Self::Int(_) => "int",
            Self::Uuid(_) => "uuid",
        }
    }

    /// Each id as `PostgreSQL` renders it in `::text`.
    fn texts(&self) -> Vec<String> {
        match self {
            Self::Int(ids) => ids.iter().map(i32::to_string).collect(),
            Self::Uuid(ids) => ids.iter().map(uuid::Uuid::to_string).collect(),
        }
    }

    /// `target_ids.difference(present)` in `CPython`'s set order, over
    /// `new` (the ids to add, possibly repeated) as texts.
    pub(crate) fn missing(
        &self,
        new: &[String],
        present: &[String],
    ) -> Result<Vec<String>, Decline> {
        match self {
            Self::Int(_) => {
                let parse = |t: &String| t.parse::<i64>().map_err(|_| Decline("m2m id"));
                let mut set = IntSet::new();
                for t in new {
                    set.add(parse(t)?);
                }
                let present = present.iter().map(parse).collect::<Result<Vec<_>, _>>()?;
                Ok(set
                    .difference_iter(present)
                    .iter()
                    .map(|id| id.to_string())
                    .collect())
            }
            Self::Uuid(_) => {
                let parse = |t: &String| {
                    uuid::Uuid::parse_str(t)
                        .map(|u| u.as_u128())
                        .map_err(|_| Decline("m2m uuid"))
                };
                let mut set = UuidSet::new();
                for t in new {
                    set.add(parse(t)?);
                }
                let present = present.iter().map(parse).collect::<Result<Vec<_>, _>>()?;
                Ok(set
                    .difference_iter(present)
                    .iter()
                    .map(|id| uuid::Uuid::from_u128(id).to_string())
                    .collect())
            }
        }
    }
}

/// The validated data: column values and many-to-many id lists.
pub(crate) struct Valid {
    pub values: Row,
    pub m2m: Vec<(&'static Through, Ids)>,
}

/// `UniqueValidator`: another row holds `value`.
async fn taken(
    ctx: &Context<'_>,
    spec: &Spec,
    column: &str,
    value: &str,
    except: Option<&str>,
) -> Result<bool, Decline> {
    let Model {
        db_table: table,
        pk_column,
        ..
    } = spec.model;
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM \"{table}\" WHERE \"{column}\" = $1 AND \
         \"{pk_column}\"::text IS DISTINCT FROM $2)"
    )))
    .bind(value)
    .bind(except)
    .fetch_one(ctx.pool)
    .await
    .map_err(db)
}

/// `serializer.is_valid()`: the fields, each followed by its
/// `validate_<field>`, then (with no field errors) the
/// `UniqueTogetherValidator`s. `Ok(Err(errors))` for its 400.
async fn validate<R: Resource>(
    ctx: &Context<'_>,
    user: &User,
    data: &Data,
    partial: bool,
    current: Option<&Row>,
) -> Result<Result<Valid, Vec<(&'static str, String)>>, Decline> {
    let spec = &R::SPEC;
    let except = match current {
        Some(row) => Some(pk_text(
            row.get(spec.model.pk_column).ok_or(Decline("pk"))?,
        )?),
        None => None,
    };
    let except = except.as_deref();
    let mut errors: Vec<(&'static str, String)> = Vec::new();
    let mut valid = Valid {
        values: Row::new(),
        m2m: Vec::new(),
    };
    for field in spec.fields {
        let required = field.required && !partial;
        let mut fail = |error: FieldError| match error {
            Ok(message) => {
                errors.push((field.name, message));
                Ok(())
            }
            Err(decline) => Err(decline),
        };
        match &field.kind {
            Kind::Char(char_field) | Kind::CharWith(char_field, _) => {
                let extra = match &field.kind {
                    Kind::CharWith(_, validator) => Some(*validator),
                    _ => None,
                };
                // `UniqueValidator` runs before `max_length`'s validator.
                let base = CharField {
                    required,
                    max_length: None,
                    ..*char_field
                };
                let text = match base.validate(data, field.name) {
                    Ok(Input::Absent) => continue,
                    Ok(Input::Null) => {
                        valid.values.insert(field.column.into(), Value::Null);
                        continue;
                    }
                    Ok(Input::Value(text)) => text,
                    Err(error) => {
                        fail(error)?;
                        continue;
                    }
                };
                // `run_validators` reports every validator's message: the
                // model field's, then the unique and length validators. A
                // blank value returns before them (`validate_<field>` still
                // runs).
                let blank = text.is_empty();
                let mut messages = Vec::new();
                if let Some(validator) = extra
                    && !blank
                    && let Some(message) = validator(&text)?
                {
                    messages.push(message);
                }
                if let Some(message) = field.unique
                    && !blank
                    && taken(ctx, spec, field.column, &text, except).await?
                {
                    messages.push(message.to_owned());
                }
                if let Some(max) = char_field.max_length
                    && text.chars().count() > max
                {
                    messages.push(format!(
                        "Ensure this field has no more than {max} characters."
                    ));
                }
                match messages.len() {
                    0 => {
                        valid
                            .values
                            .insert(field.column.into(), Value::String(text));
                    }
                    1 => fail(Ok(messages.remove(0)))?,
                    _ => return Err(Decline("several validator messages")),
                }
            }
            Kind::Json => match data.get(field.name) {
                None if required => fail(Ok("This field is required.".into()))?,
                None => {}
                Some(PyValue::None) => fail(Ok("This field may not be null.".into()))?,
                Some(value @ PyValue::Dict(_)) => {
                    valid.values.insert(field.column.into(), json_value(value)?);
                }
                // `is_dict`, after `to_internal_value` accepted the value.
                Some(_) => fail(Ok(
                    "Value must be a dictionary, and not have any duplicate keys.".into(),
                ))?,
            },
            Kind::Bool => match boolean_field(data, field.name, required) {
                Ok(Input::Value(b)) => {
                    valid.values.insert(field.column.into(), Value::Bool(b));
                }
                Ok(Input::Absent | Input::Null) => {}
                Err(error) => fail(error)?,
            },
            Kind::Choice(choices) => match data.get(field.name) {
                None if required => fail(Ok("This field is required.".into()))?,
                None => {}
                Some(value) => match choice(choices, value) {
                    Ok(text) => {
                        valid
                            .values
                            .insert(field.column.into(), Value::String(text));
                    }
                    Err(error) => fail(error)?,
                },
            },
            Kind::ForeignUuid {
                table,
                column,
                null,
            } => match data.get(field.name) {
                None if required => fail(Ok("This field is required.".into()))?,
                None => {}
                Some(PyValue::None) if *null => {
                    valid.values.insert(field.column.into(), Value::Null);
                }
                Some(PyValue::None) => fail(Ok("This field may not be null.".into()))?,
                Some(value) => match pk_uuid(ctx, table, column, value).await {
                    Ok(uuid) => {
                        valid
                            .values
                            .insert(field.column.into(), Value::String(uuid.to_string()));
                    }
                    Err(error) => fail(error)?,
                },
            },
            Kind::ForeignInt { table, column } => match data.get(field.name) {
                None if required => fail(Ok("This field is required.".into()))?,
                None => {}
                Some(PyValue::None) => fail(Ok("This field may not be null.".into()))?,
                Some(value) => match pk_int(ctx, table, column, value).await {
                    Ok(id) => {
                        valid.values.insert(field.column.into(), Value::from(id));
                    }
                    Err(error) => fail(error)?,
                },
            },
            Kind::NullableDateTime => match data.get(field.name) {
                None if required => fail(Ok("This field is required.".into()))?,
                None => {}
                Some(value) => match crate::write::nullable_datetime(value) {
                    Ok(value) => {
                        valid.values.insert(field.column.into(), value);
                    }
                    Err(error) => fail(error)?,
                },
            },
            Kind::ManyInt {
                table,
                column,
                through,
            } => match data.get(field.name) {
                None if required => fail(Ok("This field is required.".into()))?,
                None => {}
                Some(value) => match many_int(ctx, table, column, value).await {
                    Ok(ids) => {
                        let ids = Ids::Int(ids);
                        match R::validate_many(ctx, user, field.name, &ids, current).await? {
                            Some(message) => errors.push((field.name, message)),
                            None => valid.m2m.push((through, ids)),
                        }
                    }
                    Err(error) => fail(error)?,
                },
            },
            Kind::ManyUuid {
                table,
                column,
                through,
            } => match data.get(field.name) {
                None if required => fail(Ok("This field is required.".into()))?,
                None => {}
                Some(value) => match many_uuid(ctx, table, column, value).await {
                    Ok(ids) => {
                        let ids = Ids::Uuid(ids);
                        match R::validate_many(ctx, user, field.name, &ids, current).await? {
                            Some(message) => errors.push((field.name, message)),
                            None => valid.m2m.push((through, ids)),
                        }
                    }
                    Err(error) => fail(error)?,
                },
            },
        }
        if let Some(value) = valid.values.get(field.column)
            && !errors.iter().any(|(name, _)| *name == field.name)
            && let Some(message) = R::validate_field(ctx, user, field.name, value, current).await?
        {
            valid.values.remove(field.column);
            errors.push((field.name, message));
        }
    }
    if !errors.is_empty() {
        return Ok(Err(errors));
    }
    for together in spec.unique_together {
        let mut values = current.cloned().unwrap_or_default();
        values.extend(valid.values.clone());
        let columns: Vec<&str> = together.fields.iter().map(|(_, c)| *c).collect();
        // A create needs every field (`enforce_required_fields`).
        if current.is_none() && columns.iter().any(|c| !valid.values.contains_key(*c)) {
            return Err(Decline("unique together field missing"));
        }
        // The values checked: all on a create, the changed ones on an
        // update; skipped when none is left or one is null.
        let checked: Vec<Option<&Value>> = columns
            .iter()
            .filter(|c| current.is_none_or(|row| values.get(**c) != row.get(**c)))
            .map(|c| values.get(*c))
            .collect();
        let skip = checked.is_empty() || checked.iter().any(|v| v.is_none_or(Value::is_null));
        if !skip && taken_together(ctx, spec, &columns, &values, except).await? {
            let names: Vec<&str> = together.fields.iter().map(|(n, _)| *n).collect();
            return Ok(Err(vec![(
                "non_field_errors",
                format!("The fields {} must make a unique set.", names.join(", ")),
            )]));
        }
    }
    // `Serializer.validate(attrs)`, after the validators.
    if let Some(errors) = R::validate_attrs(ctx, &valid, current).await? {
        return Ok(Err(errors));
    }
    Ok(Ok(valid))
}

/// `instance.<field>.set(ids)`: the current ids, the collector's delete of
/// the dropped rows (auto-created rows get no signal), then `_add_items`.
/// `AuditMiddleware`'s global `m2m_changed` receiver rules out the fast add,
/// so the missing ids are inserted in the iteration order of
/// `target_ids.difference(queryset)`, a `CPython` set, which numbers the
/// new rows.
async fn set_m2m(
    conn: &mut PgConnection,
    through: &Through,
    owner: &Value,
    ids: &Ids,
) -> Result<(), Decline> {
    let Through {
        table,
        source,
        target,
    } = through;
    let ty = ids.sql_type();
    let owner = pk_text(owner)?;
    // The owner's key compared as text: an integer or UUID column alike.
    // Related keys travel as their text and are cast back to their type.
    let current: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT \"{target}\"::text FROM \"{table}\" WHERE \"{source}\"::text = $1"
    )))
    .bind(&owner)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let mut old = current;
    let mut new = Vec::new();
    for id in ids.texts() {
        if let Some(at) = old.iter().position(|o| *o == id) {
            old.swap_remove(at);
        } else {
            new.push(id);
        }
    }
    if !old.is_empty() {
        let rows: Vec<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT id FROM \"{table}\" WHERE (\"{source}\"::text = $1 AND \"{target}\" = \
             ANY($2::text[]::{ty}[]))"
        )))
        .bind(&owner)
        .bind(&old)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        delete_ids(conn, table, &rows).await?;
    }
    if new.is_empty() {
        return Ok(());
    }
    let present: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT \"{target}\"::text FROM \"{table}\" WHERE (\"{source}\"::text = $1 AND \
         \"{target}\" = ANY($2::text[]::{ty}[]))"
    )))
    .bind(&owner)
    .bind(&new)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let missing = ids.missing(&new, &present)?;
    if missing.is_empty() {
        return Ok(());
    }
    // `bulk_create(ignore_conflicts=True)`: one statement, rows numbered in
    // the set's order. The source column takes the owner's key as text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO \"{table}\" (\"{source}\", \"{target}\") SELECT \
         (SELECT \"{source}\" FROM jsonb_populate_record(NULL::\"{table}\", \
         jsonb_build_object('{source}', $1::text))), u.p FROM \
         unnest($2::text[]::{ty}[]) WITH ORDINALITY AS u(p, o) ORDER BY u.o ON CONFLICT DO \
         NOTHING"
    )))
    .bind(&owner)
    .bind(&missing)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

/// A write's transaction with the audit context.
pub(crate) struct Session<'a> {
    tx: Transaction<'static, Postgres>,
    audit: Option<Audit<'a>>,
}

impl<'a> Session<'a> {
    /// The checks before `save()`: `InitialPermissionsMiddleware` (the
    /// created instance, if any, and an audited write's event, task and
    /// log), then the client and audit context.
    async fn begin(
        ctx: &'a Context<'_>,
        req: &'a ApiRequest<'_>,
        tenant: &Tenant,
        user: &User,
        spec: &Spec,
        inserts: bool,
        client: &'a (String, String),
    ) -> Result<Self, Decline> {
        let mut created: Vec<(&str, &str)> = Vec::new();
        if inserts {
            created.push((spec.model.ctype_app_label, spec.model.ctype_model));
        }
        if spec.audit.is_some() {
            created.extend(SIDE_EFFECT_MODELS.iter().copied());
        }
        if !created.is_empty() && initial_permissions_apply(ctx, user, &created).await? {
            return Err(Decline("initial permissions apply"));
        }
        let audit = if spec.audit.is_some() {
            let (ip, user_agent) = client;
            Some(Audit::new(ctx, req, tenant, user, user_agent, ip).await?)
        } else {
            None
        };
        Ok(Self {
            tx: ctx.pool.begin().await.map_err(db)?,
            audit,
        })
    }

    /// The write's connection.
    pub(crate) fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    async fn render_and_commit<R: Resource>(
        mut self,
        query: &QueryDict,
        row: &Row,
        data: &Data,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        // A serializer can decline after reading the new relations. Roll
        // back before Django receives the original write.
        let answer = match R::render(self.conn(), query, row, Some(data), status, allow).await {
            Ok(answer) => answer,
            Err(decline) => {
                let _ = self.tx.rollback().await;
                return Err(decline);
            }
        };
        Ok(self.commit(answer, allow).await)
    }

    async fn commit(self, answer: Answer, allow: &'static str) -> Answer {
        // A connection failure during COMMIT can leave the outcome unknown.
        // Reply locally so the original write is never replayed in Django.
        if self.tx.commit().await.is_err() {
            return drf::detail(500, "Internal server error.", allow);
        }
        answer
    }

    /// An `AuditMiddleware` event (`model` is `model_to_dict`).
    pub(crate) async fn event(
        &mut self,
        ctx: &Context<'_>,
        action: &str,
        model: Option<Value>,
    ) -> Result<(), Decline> {
        match (&self.audit, model) {
            (Some(audit), Some(model)) => audit.event(&mut self.tx, action, model, ctx.now).await,
            (None, None) => Ok(()),
            _ => Err(Decline("audit mismatch")),
        }
    }
}

fn admit_user<R: Resource>(user: &User) -> Result<(), Decline> {
    if R::SUPERUSER_ONLY
        && (!user.is_authenticated() || !user.subject().is_active || !user.subject().is_superuser)
    {
        return Err(Decline("superuser write required"));
    }
    Ok(())
}

/// The audit context's client; only an audited write needs it.
fn session_client(spec: &Spec, req: &ApiRequest<'_>) -> Result<(String, String), Decline> {
    if spec.audit.is_some() {
        client(req)
    } else {
        Ok((String::new(), String::new()))
    }
}

/// `get_object()`: [`Resource::find`], then the object permission.
async fn get_object<R: Resource>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    user: &User,
    pk: &str,
) -> Result<Result<Row, Answer>, Decline> {
    let found = match R::find(ctx, query, user, pk).await? {
        Ok(found) => found,
        Err(answer) => return Ok(Err(answer)),
    };
    let access = ak_rbac::has_object_permission(
        ctx.pool,
        user.subject(),
        req.method,
        &Object {
            model: R::SPEC.model,
            pk: &found.pk,
        },
        found.owner,
    )
    .await
    .map_err(|_| Decline("object permission raised"))?;
    match access {
        Access::Allow => {}
        Access::NotFound => {
            return Ok(Err(drf::detail(404, "Not found.", R::ALLOW_DETAIL)));
        }
        Access::Deny => return Ok(Err(drf::permission_denied(user, R::ALLOW_DETAIL))),
    }
    let Model {
        db_table: table,
        pk_column,
        ..
    } = R::SPEC.model;
    load(ctx, table, pk_column, &found.pk)
        .await?
        .map(Ok)
        .ok_or(Decline("row gone"))
}

fn admit_data<R: Resource>(
    user: &User,
    query: &QueryDict,
    data: &Data,
    current: Option<&Row>,
) -> Result<(), Decline> {
    if R::SPEC.decline_keys.iter().any(|k| data.get(k).is_some()) {
        return Err(Decline("field write not reproduced"));
    }
    if let Some(admit) = R::ADMIT_DATA {
        admit(user, query, data, current)?;
    }
    Ok(())
}

/// `create()`: `POST` on the list route.
pub(crate) async fn create<R: Resource>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
) -> Result<Answer, Decline> {
    let spec = &R::SPEC;
    let tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, R::ALLOW_LIST).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    admit_user::<R>(&user)?;
    let allowed =
        ak_rbac::has_permission(ctx.pool, user.subject(), "POST", &spec.model, false, false)
            .await
            .map_err(|_| Decline("permission raised"))?;
    if !allowed || !user.is_authenticated() {
        return Ok(drf::permission_denied(&user, R::ALLOW_LIST));
    }
    let data = json_body(req)?;
    admit_data::<R>(&user, query, &data, None)?;
    let mut valid = match validate::<R>(ctx, &user, &data, false, None).await? {
        Ok(valid) => valid,
        Err(errors) => return Ok(field_errors(&errors, R::ALLOW_LIST)),
    };
    if let Some(prepare) = R::PREPARE_SAVE {
        prepare(ctx, &tenant, &user, &data, &mut valid.values, true).await?;
    }
    let Model {
        db_table: table,
        pk_column,
        ..
    } = spec.model;
    let key = match spec.pk {
        Pk::Uuid4 => Some(Value::String(uuid::Uuid::new_v4().to_string())),
        Pk::Serial => None,
    };
    let mut values = Row::new();
    if let Some(key) = &key {
        values.insert(pk_column.into(), key.clone());
    }
    for (column, default) in spec.defaults {
        values.insert((*column).into(), default.value());
    }
    values.extend(valid.values);
    for column in spec.auto_now {
        values.insert((*column).into(), Value::String(ctx.now.to_rfc3339()));
    }
    let client = session_client(spec, req)?;
    let mut session = Session::begin(ctx, req, &tenant, &user, spec, true, &client).await?;
    if let Some(parent) = &spec.parent {
        let mut parent_values = Row::new();
        parent_values.insert(
            parent.pk_column.into(),
            key.clone().ok_or(Decline("parent key"))?,
        );
        for (column, default) in parent.defaults {
            parent_values.insert((*column).into(), default.value());
        }
        insert(
            &mut session.tx,
            (parent.table, parent.pk_column),
            false,
            &parent_values,
        )
        .await?;
    }
    let serial = matches!(spec.pk, Pk::Serial);
    let saved = insert(&mut session.tx, (table, pk_column), serial, &values).await?;
    R::post_save(ctx, &mut session.tx, &saved).await?;
    session
        .event(ctx, "model_created", audit_model(spec, &saved)?)
        .await?;
    let pk = saved.get(spec.model.pk_column).ok_or(Decline("pk"))?;
    if !R::set_relations(ctx, &mut session, &saved, &valid.m2m, true, false).await? {
        for (through, ids) in &valid.m2m {
            set_m2m(&mut session.tx, through, pk, ids).await?;
        }
    }
    session
        .render_and_commit::<R>(query, &saved, &data, 201, R::ALLOW_LIST)
        .await
}

/// `update()`/`partial_update()`: `PUT`/`PATCH` on the detail route.
pub(crate) async fn update<R: Resource>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    pk: &str,
) -> Result<Answer, Decline> {
    let spec = &R::SPEC;
    let tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, R::ALLOW_DETAIL).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    admit_user::<R>(&user)?;
    let current = match get_object::<R>(ctx, req, query, &user, pk).await? {
        Ok(row) => row,
        Err(answer) => return Ok(answer),
    };
    let key = current.get(spec.model.pk_column).ok_or(Decline("pk"))?;
    let data = json_body(req)?;
    admit_data::<R>(&user, query, &data, Some(&current))?;
    let partial = req.method == "PATCH";
    let mut valid = match validate::<R>(ctx, &user, &data, partial, Some(&current)).await? {
        Ok(valid) => valid,
        Err(errors) => return Ok(field_errors(&errors, R::ALLOW_DETAIL)),
    };
    if let Some(prepare) = R::PREPARE_SAVE {
        prepare(ctx, &tenant, &user, &data, &mut valid.values, false).await?;
    }
    let parent_row = match &spec.parent {
        Some(parent) => Some(
            load(ctx, parent.table, parent.pk_column, &pk_text(key)?)
                .await?
                .ok_or(Decline("parent gone"))?,
        ),
        None => None,
    };
    let mut values = current.clone();
    values.extend(valid.values);
    for column in spec.auto_now {
        values.insert((*column).into(), Value::String(ctx.now.to_rfc3339()));
    }
    let client = session_client(spec, req)?;
    let mut session = Session::begin(ctx, req, &tenant, &user, spec, false, &client).await?;
    // `_save_parents` first. Deleted meanwhile: `save()` would insert it
    // again.
    if let (Some(parent), Some(parent_row)) = (&spec.parent, &parent_row) {
        update_row(
            &mut session.tx,
            (parent.table, parent.pk_column),
            parent_row,
            &[],
        )
        .await?
        .ok_or(Decline("parent gone"))?;
    }
    let saved = update_row(
        &mut session.tx,
        (spec.model.db_table, spec.model.pk_column),
        &values,
        R::UPDATE_EXCLUDED_COLUMNS,
    )
    .await?
    .ok_or(Decline("row gone"))?;
    R::post_save(ctx, &mut session.tx, &saved).await?;
    session
        .event(ctx, "model_updated", audit_model(spec, &saved)?)
        .await?;
    if !R::set_relations(ctx, &mut session, &saved, &valid.m2m, false, partial).await? {
        for (through, ids) in &valid.m2m {
            set_m2m(&mut session.tx, through, key, ids).await?;
        }
    }
    session
        .render_and_commit::<R>(query, &saved, &data, 200, R::ALLOW_DETAIL)
        .await
}

/// `destroy()`: `DELETE` on the detail route.
pub(crate) async fn destroy<R: Resource>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    pk: &str,
) -> Result<Answer, Decline> {
    let spec = &R::SPEC;
    let tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, R::ALLOW_DETAIL).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    admit_user::<R>(&user)?;
    let current = match get_object::<R>(ctx, req, query, &user, pk).await? {
        Ok(row) => row,
        Err(answer) => return Ok(answer),
    };
    let collected = R::collect(ctx, &current).await?;
    let Model {
        db_table: table,
        pk_column,
        ..
    } = spec.model;
    let mut handled: Vec<&str> = collected.deletes.iter().map(|(t, _)| *t).collect();
    handled.push(table);
    if referenced_elsewhere(ctx, (table, pk_column), &current, &handled).await? {
        return Err(Decline("referenced by rows not collected"));
    }
    let parent_row = match &spec.parent {
        Some(parent) => {
            let key = pk_text(current.get(pk_column).ok_or(Decline("pk"))?)?;
            let row = load(ctx, parent.table, parent.pk_column, &key)
                .await?
                .ok_or(Decline("parent gone"))?;
            if referenced_elsewhere(ctx, (parent.table, parent.pk_column), &row, &handled).await? {
                return Err(Decline("parent referenced by rows not collected"));
            }
            Some(row)
        }
        None => None,
    };
    let client = session_client(spec, req)?;
    let mut session = Session::begin(ctx, req, &tenant, &user, spec, false, &client).await?;
    if spec.audit.is_none() && !collected.events.is_empty() {
        return Err(Decline("collected events without audit"));
    }
    for model in collected.events {
        session.event(ctx, "model_deleted", Some(model)).await?;
    }
    session
        .event(ctx, "model_deleted", audit_model(spec, &current)?)
        .await?;
    for (table, ids) in &collected.deletes {
        match ids {
            DeleteIds::Int(ids) => delete_ids(&mut session.tx, table, ids).await?,
            DeleteIds::Uuid { column, ids } => {
                // DeleteQuery.delete_batch issues one IN query per 100 keys.
                for batch in ids.chunks(100) {
                    sqlx::query(sqlx::AssertSqlSafe(format!(
                        "DELETE FROM \"{table}\" WHERE \"{table}\".\"{column}\" = ANY($1)"
                    )))
                    .bind(batch)
                    .persistent(false)
                    .execute(session.conn())
                    .await
                    .map_err(db)?;
                }
            }
        }
    }
    delete_row(&mut session.tx, (table, pk_column), current).await?;
    if let (Some(parent), Some(row)) = (&spec.parent, parent_row) {
        delete_row(&mut session.tx, (parent.table, parent.pk_column), row).await?;
    }
    match session.tx.commit().await {
        Ok(()) => Ok(no_content(R::ALLOW_DETAIL)),
        // A deferred FK violation means PostgreSQL rejected the transaction.
        // Django can now collect a reference that appeared after our check.
        Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => {
            Err(Decline("referenced by rows added during delete"))
        }
        // Losing the connection during COMMIT leaves the outcome unknown.
        Err(_) => Ok(drf::detail(500, "Internal server error.", R::ALLOW_DETAIL)),
    }
}
