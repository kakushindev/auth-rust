//! dramatiq's `Message` as `PickleEncoder` stores it.
//!
//! `authentik_tasks_task.message` is `pickle.dumps(message.asdict())`, a dict
//! of `queue_name`, `actor_name`, `args` (a tuple), `kwargs`, `options`,
//! `message_id` and `message_timestamp`.

use ak_pickle::{Construct, Value, write::Obj};
use uuid::Uuid;

use crate::Decline;

/// A message argument, owned (the pickle reader's values are not `Send`):
/// the shapes the ported actors take. Anything else is [`Arg::Other`],
/// which every actor declines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    None,
    Bool(bool),
    Int(i128),
    Str(String),
    /// A `uuid.UUID`.
    Uuid(Uuid),
    Tuple(Vec<Self>),
    List(Vec<Self>),
    Other,
}

impl Arg {
    fn from_value(value: &Value) -> Self {
        match value {
            Value::None => Self::None,
            Value::Bool(b) => Self::Bool(*b),
            Value::Int(i) => Self::Int(*i),
            Value::Str(s) => Self::Str(s.clone()),
            Value::Tuple(items) => Self::Tuple(items.iter().map(Self::from_value).collect()),
            Value::List(items) => Self::List(items.borrow().iter().map(Self::from_value).collect()),
            Value::Object(_) => uuid_value(value).map_or(Self::Other, Self::Uuid),
            _ => Self::Other,
        }
    }

    /// The items of a `tuple` or `list`.
    pub fn items(&self) -> Option<&[Self]> {
        match self {
            Self::Tuple(items) | Self::List(items) => Some(items),
            _ => None,
        }
    }
}

/// A decoded message.
#[derive(Debug)]
pub struct Message {
    pub actor_name: String,
    pub args: Vec<Arg>,
    /// `kwargs` items, in order.
    pub kwargs: Vec<(String, Arg)>,
}

/// `Message.decode`.
///
/// # Errors
///
/// A pickle this reader cannot read or a dict that is not a message: the
/// Python worker decides what to do with it.
pub fn decode(data: &[u8]) -> Result<Message, Decline> {
    const INVALID: Decline = Decline("message pickle");
    let value = ak_pickle::loads(data).map_err(|_| INVALID)?;
    let actor_name = value
        .get("actor_name")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or(INVALID)?;
    let args = match value.get("args").ok_or(INVALID)? {
        Value::Tuple(items) => items.iter().map(Arg::from_value).collect(),
        Value::List(items) => items.borrow().iter().map(Arg::from_value).collect(),
        _ => return Err(INVALID),
    };
    let kwargs = match value.get("kwargs") {
        None => Vec::new(),
        Some(Value::Dict(items)) => items
            .borrow()
            .iter()
            .map(|(k, v)| Ok((k.as_str().ok_or(INVALID)?.to_owned(), Arg::from_value(v))))
            .collect::<Result<_, Decline>>()?,
        Some(_) => return Err(INVALID),
    };
    Ok(Message {
        actor_name,
        args,
        kwargs,
    })
}

/// A Python `int` that fits `i64`.
pub fn int(value: &Arg) -> Option<i64> {
    match value {
        Arg::Int(i) => i64::try_from(*i).ok(),
        _ => None,
    }
}

/// A `str`.
pub fn text(value: &Arg) -> Option<&str> {
    match value {
        Arg::Str(s) => Some(s),
        _ => None,
    }
}

/// A `bool`.
pub fn boolean(value: &Arg) -> Option<bool> {
    match value {
        Arg::Bool(b) => Some(*b),
        _ => None,
    }
}

/// A `uuid.UUID`.
pub fn uuid(value: &Arg) -> Option<Uuid> {
    match value {
        Arg::Uuid(u) => Some(*u),
        _ => None,
    }
}

/// An unsigned integer pickled as `LONG1` bytes (two's complement, little
/// endian), as `uuid.UUID.int` above `i128::MAX` is.
fn u128_from_le(bytes: &[u8]) -> Option<u128> {
    let (value, rest) = bytes.split_at_checked(16).unwrap_or((bytes, &[]));
    if rest.iter().any(|&b| b != 0) || bytes.last().is_some_and(|&b| b & 0x80 != 0) {
        return None;
    }
    let mut buf = [0_u8; 16];
    buf.get_mut(..value.len())?.copy_from_slice(value);
    Some(u128::from_le_bytes(buf))
}

/// A `uuid.UUID`: `NEWOBJ` of `uuid.UUID` with state `{"int": …}` (and
/// `is_safe` when known).
fn uuid_value(value: &Value) -> Option<Uuid> {
    let Value::Object(object) = value else {
        return None;
    };
    let object = object.borrow();
    if object.construct != Construct::NewObj
        || !matches!(&object.callable, Value::Global { module, name } if module == "uuid" && name == "UUID")
    {
        return None;
    }
    let int = object.state.as_ref()?.get("int")?;
    let raw = match int {
        Value::Int(i) => u128::try_from(i).ok()?,
        Value::BigInt(bytes) => u128_from_le(&bytes)?,
        _ => return None,
    };
    Some(Uuid::from_u128(raw))
}

/// The value as the pickle writer's tree, for passing an argument on to
/// another message unchanged.
pub fn to_obj(value: &Arg) -> Option<Obj> {
    Some(match value {
        Arg::None => Obj::None,
        Arg::Bool(b) => Obj::Bool(*b),
        Arg::Int(i) => Obj::Int(*i),
        Arg::Str(s) => Obj::Str(s.clone()),
        Arg::Uuid(u) => Obj::uuid(u.as_u128()),
        Arg::Tuple(items) => Obj::Tuple(items.iter().map(to_obj).collect::<Option<_>>()?),
        Arg::List(items) => Obj::List(items.iter().map(to_obj).collect::<Option<_>>()?),
        Arg::Other => return None,
    })
}

/// `str(value)` of a primary key argument: an `int`, a `str` or a
/// `uuid.UUID` (hyphenated).
pub fn pk_str(value: &Arg) -> Option<String> {
    match value {
        Arg::Int(i) => Some(i.to_string()),
        Arg::Str(s) => Some(s.clone()),
        Arg::Uuid(u) => Some(u.hyphenated().to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ak_pickle::write::dumps;

    use super::*;

    fn sample(args: Vec<Obj>) -> Vec<u8> {
        dumps(&Obj::Dict(vec![
            (Obj::str("queue_name"), Obj::interned("default")),
            (
                Obj::str("actor_name"),
                Obj::str("authentik.events.tasks.event_trigger_dispatch"),
            ),
            (Obj::str("args"), Obj::Tuple(args)),
            (Obj::str("kwargs"), Obj::Dict(Vec::new())),
            (Obj::str("options"), Obj::Dict(Vec::new())),
            (Obj::str("message_id"), Obj::str("x")),
            (Obj::str("message_timestamp"), Obj::Int(1)),
        ]))
    }

    #[test]
    fn decodes_uuid_arguments_of_both_widths() {
        let low = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let high = Uuid::from_u128(0xf123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let message = decode(&sample(vec![
            Obj::uuid(low.as_u128()),
            Obj::uuid(high.as_u128()),
            Obj::Int(7),
            Obj::str("a"),
        ]))
        .expect("decode");
        assert_eq!(
            message.actor_name,
            "authentik.events.tasks.event_trigger_dispatch"
        );
        assert_eq!(message.args.first().and_then(uuid), Some(low));
        assert_eq!(message.args.get(1).and_then(uuid), Some(high));
        assert_eq!(message.args.get(2).and_then(int), Some(7));
        assert_eq!(message.args.get(3).and_then(text), Some("a"));
        assert_eq!(
            message.args.get(1).and_then(to_obj),
            Some(Obj::uuid(high.as_u128()))
        );
        assert_eq!(
            message.args.first().and_then(pk_str).as_deref(),
            Some("01234567-89ab-cdef-0123-456789abcdef")
        );
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(
            decode(b"not a pickle").err(),
            Some(Decline("message pickle"))
        );
    }
}
