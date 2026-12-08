use ak_pickle::{
    Construct, Value, loads,
    write::{Obj, dumps},
};
use serde_json::json;

#[test]
#[expect(
    clippy::tests_outside_test_module,
    reason = "an integration test file is its own test crate"
)]
#[expect(
    clippy::print_stdout,
    reason = "wire input for the pinned Django fixture verifier"
)]
fn pending_user_matches_django_storage() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/pending_user_vectors.json"))
            .expect("Django pending_user fixtures");
    let django_version = fixture["django_version"].as_str().expect("Django version");

    for (name, last_login) in [
        ("no_last_login", Obj::None),
        ("with_last_login", utc_datetime(3, 2, [21, 43, 15], 987_654)),
    ] {
        let fields = vec![
            ("id", Obj::Int(4242)),
            ("password", Obj::str("!synthetic-pending-user")),
            ("last_login", last_login),
            ("username", Obj::str("fixture-pending")),
            ("first_name", Obj::str("Fixture")),
            ("last_name", Obj::str("Example")),
            ("email", Obj::str("fixture-pending@example.invalid")),
            ("is_active", Obj::Bool(true)),
            ("date_joined", utc_datetime(2, 29, [12, 34, 56], 654_321)),
            (
                "attributes",
                Obj::Dict(vec![(Obj::str("fixture"), Obj::str("identification"))]),
            ),
            ("uuid", Obj::uuid(0xa000_0000_0000_0000_0000_0000_0000_1092)),
            ("name", Obj::str("Fixture Example")),
            ("path", Obj::str("users")),
            ("type", Obj::str("internal")),
            (
                "password_change_date",
                utc_datetime(3, 1, [1, 2, 3], 123_456),
            ),
            ("last_updated", utc_datetime(3, 3, [4, 5, 6], 7)),
        ];
        assert_eq!(
            json!(fields.iter().map(|(field, _)| field).collect::<Vec<_>>()),
            fixture["user_fields"],
        );
        let user = Obj::model("authentik_core", "User", fields, django_version);
        let written = dumps(&user);
        let reference = hex::decode(fixture["protocol_5"][name].as_str().expect("pickle hex"))
            .expect("reference User bytes");
        assert!(written.starts_with(&[0x80, 5]), "{name} protocol");

        // Django memoizes the UTC singleton and shares the "uuid" field key
        // with the UUID module name. Compare the decoded trees by value.
        let reference = loads(&reference).expect("decode Django User");
        let actual = loads(&written).expect("decode Rust User");
        assert_eq!(expanded(&actual), expanded(&reference), "{name}");
        println!("pending_user_pickle {name} {}", hex::encode(&written));
    }
}

fn utc_datetime(month: u8, day: u8, time: [u8; 3], microsecond: u32) -> Obj {
    // CPython datetime.__reduce_ex__(5) packs 2024 and the microseconds big-endian.
    let [year_hi, year_lo] = 2024_u16.to_be_bytes();
    let [hour, minute, second] = time;
    let [_, micro_hi, micro_mid, micro_lo] = microsecond.to_be_bytes();
    let packed = vec![
        year_hi, year_lo, month, day, hour, minute, second, micro_hi, micro_mid, micro_lo,
    ];
    let zero_offset = Obj::Reduce {
        callable: Box::new(Obj::global("datetime", "timedelta")),
        args: vec![Obj::Int(0), Obj::Int(0), Obj::Int(0)],
        state: None,
    };
    let utc = Obj::Reduce {
        callable: Box::new(Obj::global("datetime", "timezone")),
        args: vec![zero_offset],
        state: None,
    };
    Obj::Reduce {
        callable: Box::new(Obj::global("datetime", "datetime")),
        args: vec![Obj::Bytes(packed), utc],
        state: None,
    }
}

// Expand memo references in these acyclic fixtures into comparable Obj trees.
fn expanded(value: &Value) -> Obj {
    match value {
        Value::None => Obj::None,
        Value::Bool(value) => Obj::Bool(*value),
        Value::Int(value) => Obj::Int(*value),
        Value::BigInt(bytes) => Obj::Long(bytes.clone()),
        Value::Str(value) => Obj::str(value),
        Value::Bytes(bytes) => Obj::Bytes(bytes.clone()),
        Value::Tuple(items) => Obj::Tuple(items.iter().map(expanded).collect()),
        Value::Dict(entries) => Obj::Dict(
            entries
                .borrow()
                .iter()
                .map(|(key, value)| (expanded(key), expanded(value)))
                .collect(),
        ),
        Value::Global { module, name } => Obj::global(module, name),
        Value::Object(object) => {
            let object = object.borrow();
            assert!(object.kwargs.is_none());
            assert!(object.list_items.is_empty() && object.dict_items.is_empty());
            let Value::Tuple(args) = &object.args else {
                panic!("constructor arguments should be a tuple");
            };
            let args = args.iter().map(expanded).collect();
            let callable = Box::new(expanded(&object.callable));
            let state = object.state.as_ref().map(|state| Box::new(expanded(state)));
            match object.construct {
                Construct::Reduce => Obj::Reduce {
                    callable,
                    args,
                    state,
                },
                Construct::NewObj => Obj::NewObj {
                    cls: callable,
                    args,
                    state,
                },
            }
        }
        value => panic!("unexpected value in User fixture: {value:?}"),
    }
}
