//! Django's cached `PolicyResult` from `PolicyProcess.execute`.

use ak_pickle::{
    Construct, Value,
    write::{Obj, dumps},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use uuid::Uuid;

use crate::Decline;

const RESULT_MODULE: &str = "authentik.policies.types";
const RESULT_CLASS: &str = "PolicyResult";
const BINDING_APP: &str = "authentik_policies";
const BINDING_MODEL: &str = "PolicyBinding";
const BINDING_PK: &str = "policy_binding_uuid";
const INVALID: Decline = Decline("policy result cache pickle");

pub(crate) struct Binding {
    pub id: Uuid,
    pub policy_id: Uuid,
    pub target_id: Uuid,
    pub group_id: Option<Uuid>,
    pub user_id: Option<i32>,
    pub negate: bool,
    pub timeout: i32,
    pub failure_result: bool,
    pub order: i32,
}

pub(super) fn encode(binding: &Binding, passing: bool) -> String {
    encode_with(binding, passing, Obj::None)
}

/// `encode` with the policy's `raw_result` (an expression's return value).
pub(super) fn encode_with(binding: &Binding, passing: bool, raw_result: Obj) -> String {
    let source_binding = Obj::model(
        BINDING_APP,
        BINDING_MODEL,
        vec![
            (BINDING_PK, Obj::uuid(binding.id.as_u128())),
            ("enabled", Obj::Bool(true)),
            ("policy_id", Obj::uuid(binding.policy_id.as_u128())),
            (
                "group_id",
                binding
                    .group_id
                    .map_or(Obj::None, |id| Obj::uuid(id.as_u128())),
            ),
            (
                "user_id",
                binding
                    .user_id
                    .map_or(Obj::None, |id| Obj::Int(i128::from(id))),
            ),
            ("target_id", Obj::uuid(binding.target_id.as_u128())),
            ("negate", Obj::Bool(binding.negate)),
            ("timeout", Obj::Int(i128::from(binding.timeout))),
            ("failure_result", Obj::Bool(binding.failure_result)),
            ("order", Obj::Int(i128::from(binding.order))),
        ],
        ak_events::DJANGO_VERSION,
    );
    let slots = Obj::Dict(vec![
        (Obj::interned("passing"), Obj::Bool(passing)),
        (Obj::interned("messages"), Obj::Tuple(Vec::new())),
        (Obj::interned("raw_result"), raw_result),
        (Obj::interned("source_binding"), source_binding),
        (Obj::interned("source_results"), Obj::List(Vec::new())),
        (Obj::interned("log_messages"), Obj::List(Vec::new())),
        // The result is cached before PolicyProcess.run records the elapsed time.
        (Obj::interned("_exec_time"), Obj::None),
    ]);
    STANDARD.encode(dumps(&Obj::NewObj {
        cls: Box::new(Obj::global(RESULT_MODULE, RESULT_CLASS)),
        args: Vec::new(),
        // A slots-only instance has BUILD state (instance dict, slot dict).
        state: Some(Box::new(Obj::Tuple(vec![Obj::None, slots]))),
    }))
}

pub(super) fn decode(encoded: &str, binding_id: Uuid) -> Result<bool, Decline> {
    let bytes = STANDARD.decode(encoded).map_err(|_| INVALID)?;
    if !matches!(bytes.as_slice(), [0x80, 2..=5, ..]) || bytes.last() != Some(&b'.') {
        return Err(INVALID);
    }
    let result = ak_pickle::loads(&bytes).map_err(|_| INVALID)?;
    read_passing(&result, binding_id).ok_or(INVALID)
}

fn read_passing(result: &Value, binding_id: Uuid) -> Option<bool> {
    let Value::Tuple(state) = object_state(
        result,
        Construct::NewObj,
        RESULT_MODULE,
        RESULT_CLASS,
        <[Value]>::is_empty,
    )?
    else {
        return None;
    };
    let [Value::None, slots @ Value::Dict(_)] = state.as_slice() else {
        return None;
    };
    let Value::Bool(passing) = slots.get("passing")? else {
        return None;
    };
    let binding_state = object_state(
        &slots.get("source_binding")?,
        Construct::Reduce,
        "django.db.models.base",
        "model_unpickle",
        |args| match args {
            [Value::Tuple(label)] => matches!(
                label.as_slice(),
                [Value::Str(app), Value::Str(model)] if app == BINDING_APP && model == BINDING_MODEL
            ),
            _ => false,
        },
    )?;
    let id_state = object_state(
        &binding_state.get(BINDING_PK)?,
        Construct::NewObj,
        "uuid",
        "UUID",
        <[Value]>::is_empty,
    )?;
    let id = match id_state.get("int")? {
        Value::Int(n) => u128::try_from(n).ok()?,
        Value::BigInt(n) if n.len() == 17 && n[16] == 0 => {
            u128::from_le_bytes(n[..16].try_into().ok()?)
        }
        _ => return None,
    };
    (id == binding_id.as_u128()).then_some(passing)
}

fn object_state(
    value: &Value,
    construct: Construct,
    module: &str,
    name: &str,
    valid_args: impl FnOnce(&[Value]) -> bool,
) -> Option<Value> {
    let Value::Object(obj) = value else {
        return None;
    };
    let obj = obj.borrow();
    let Value::Global { module: m, name: n } = &obj.callable else {
        return None;
    };
    let Value::Tuple(args) = &obj.args else {
        return None;
    };
    if obj.construct != construct
        || m != module
        || n != name
        || obj.kwargs.is_some()
        || !obj.list_items.is_empty()
        || !obj.dict_items.is_empty()
        || !valid_args(args)
    {
        return None;
    }
    obj.state.clone()
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use uuid::{Uuid, uuid};

    use super::{Binding, INVALID, decode, encode};

    // CPython 3.14 / Django 5.2.17: PolicyResult(False, "message from Django")
    // with a saved PolicyBinding whose fields_cache contains its policy.
    const DJANGO_RESULT: &str = concat!(
        "gAWVVgMAAAAAAACMGGF1dGhlbnRpay5wb2xpY2llcy50eXBlc5SMDFBvbGljeVJlc3VsdJSTlCmBlE59lCiMB3Bhc3NpbmeU",
        "iYwIbWVzc2FnZXOUjBNtZXNzYWdlIGZyb20gRGphbmdvlIWUjApyYXdfcmVzdWx0lE6MDnNvdXJjZV9iaW5kaW5nlIwVZGph",
        "bmdvLmRiLm1vZGVscy5iYXNllIwObW9kZWxfdW5waWNrbGWUk5SMEmF1dGhlbnRpa19wb2xpY2llc5SMDVBvbGljeUJpbmRp",
        "bmeUhpSFlFKUfZQojAZfc3RhdGWUaAuMCk1vZGVsU3RhdGWUk5QpgZR9lCiMDGZpZWxkc19jYWNoZZR9lIwGcG9saWN5lGgN",
        "aA6MBlBvbGljeZSGlIWUUpR9lChoFGgWKYGUfZQojAZhZGRpbmeUiYwCZGKUjAdkZWZhdWx0lGgZfZR1YowHY3JlYXRlZJSM",
        "CGRhdGV0aW1llIwIZGF0ZXRpbWWUk5RDCgfqDAUODRYJDd6UaCiMCHRpbWV6b25llJOUaCiMCXRpbWVkZWx0YZSTlEsASwBL",
        "AIeUUpSFlFKUhpRSlIwMbGFzdF91cGRhdGVklGgqQwoH6gwFDg0WCQ4QlGgzhpRSlIwLcG9saWN5X3V1aWSUjAR1dWlklIwE",
        "VVVJRJSTlCmBlH2UjANpbnSUSwFzYowEbmFtZZSMBnBvbGljeZSMEWV4ZWN1dGlvbl9sb2dnaW5nlImMD19kamFuZ29fdmVy",
        "c2lvbpSMBjUuMi4xN5R1YnNoI4loJGgldWKME3BvbGljeV9iaW5kaW5nX3V1aWSUaD0pgZR9lGhAihFnRSMB782riRAyVHaY",
        "utz+AHNijAdlbmFibGVklIiMCXBvbGljeV9pZJRoPSmBlH2UaEBLAXNijAhncm91cF9pZJRoPSmBlH2UaEBLA3NijAd1c2Vy",
        "X2lklEsEjAl0YXJnZXRfaWSUaD0pgZR9lGhASwJzYowGbmVnYXRllIiMB3RpbWVvdXSUSx6MDmZhaWx1cmVfcmVzdWx0lImM",
        "BW9yZGVylEr/////aERoRXVijA5zb3VyY2VfcmVzdWx0c5RdlIwMbG9nX21lc3NhZ2VzlF2UjApfZXhlY190aW1llE51hpRi",
        "Lg==",
    );
    const DJANGO_BINDING_ID: Uuid = uuid!("fedcba98-7654-3210-89ab-cdef01234567");

    fn binding(id: Uuid) -> Binding {
        Binding {
            id,
            policy_id: Uuid::from_u128(1),
            target_id: Uuid::from_u128(2),
            group_id: None,
            user_id: Some(4),
            negate: true,
            timeout: 30,
            failure_result: false,
            order: -1,
        }
    }

    #[test]
    fn round_trips_both_booleans_and_uuid_widths() {
        for (id, passing) in [(Uuid::from_u128(1), true), (DJANGO_BINDING_ID, false)] {
            assert_eq!(decode(&encode(&binding(id), passing), id), Ok(passing));
        }
    }

    #[test]
    fn reads_django_false_with_messages() {
        assert_eq!(decode(DJANGO_RESULT, DJANGO_BINDING_ID), Ok(false));
    }

    #[test]
    fn declines_other_binding_or_corrupt_pickle() {
        assert_eq!(decode(DJANGO_RESULT, Uuid::from_u128(1)), Err(INVALID));
        assert_eq!(decode("*", DJANGO_BINDING_ID), Err(INVALID));
        let mut bytes = STANDARD.decode(DJANGO_RESULT).expect("Django fixture");
        bytes.pop();
        assert_eq!(
            decode(&STANDARD.encode(bytes), DJANGO_BINDING_ID),
            Err(INVALID)
        );
    }

    #[test]
    fn declines_wrong_result_binding_or_passing_type() {
        let bytes = STANDARD.decode(DJANGO_RESULT).expect("Django fixture");
        // Change one byte at a time while preserving the pickle structure.
        for (marker, offset, replacement) in [
            (b"PolicyResult".as_slice(), 0, b'X'),
            (b"PolicyBinding".as_slice(), 0, b'X'),
            (b"passing\x94\x89".as_slice(), 8, b'N'),
        ] {
            let mut changed = bytes.clone();
            let start = bytes
                .windows(marker.len())
                .position(|part| part == marker)
                .expect("marker in Django fixture");
            changed[start + offset] = replacement;
            ak_pickle::loads(&changed).expect("structurally valid pickle");
            assert_eq!(
                decode(&STANDARD.encode(changed), DJANGO_BINDING_ID),
                Err(INVALID)
            );
        }
    }
}
