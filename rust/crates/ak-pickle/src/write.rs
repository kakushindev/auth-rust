//! A pickle writer: `pickle.dumps(obj, protocol=5)` as `CPython` 3.14's C
//! pickler writes it, for the object graphs authentik's write paths store
//! (task messages, session data, model instances).
//!
//! The graph is an [`Obj`] tree. `CPython` memoizes by object identity, and
//! in this tree every node is a distinct object except where the writer
//! knows Python shares one: a class (`Global`) is memoized by its qualified
//! name, and a module name by its text, since classes of one module carry
//! the same interned `__module__` string.

use std::collections::HashMap;

/// An object to pickle.
#[derive(Debug, Clone, PartialEq)]
pub enum Obj {
    None,
    Bool(bool),
    Int(i128),
    /// An `int` outside `i128`: its `encode_long` bytes.
    Long(Vec<u8>),
    Float(f64),
    Str(String),
    /// A `str` Python interns: an identifier-like constant from code, or an
    /// attribute name (`__dict__` keys). Equal interned strings are one
    /// object, so a repeat is a memo reference.
    Interned(String),
    Bytes(Vec<u8>),
    Tuple(Vec<Self>),
    List(Vec<Self>),
    /// Items in insertion order.
    Dict(Vec<(Self, Self)>),
    /// A class or function, `module.qualname`.
    Global {
        module: String,
        name: String,
    },
    /// `copyreg.__newobj__`: `cls.__new__(cls, *args)`, then `BUILD` with
    /// `state`.
    NewObj {
        cls: Box<Self>,
        args: Vec<Self>,
        state: Option<Box<Self>>,
    },
    /// `NEWOBJ`, followed by dictionary items in insertion order, then
    /// `BUILD` with `state`.
    NewObjWithDictItems {
        cls: Box<Self>,
        args: Vec<Self>,
        dict_items: Vec<(Self, Self)>,
        state: Option<Box<Self>>,
    },
    /// `callable(*args)`, then `BUILD` with `state`.
    Reduce {
        callable: Box<Self>,
        args: Vec<Self>,
        state: Option<Box<Self>>,
    },
}

impl Obj {
    #[must_use]
    pub fn str(s: &str) -> Self {
        Self::Str(s.to_owned())
    }

    #[must_use]
    pub fn interned(s: &str) -> Self {
        Self::Interned(s.to_owned())
    }

    #[must_use]
    pub fn global(module: &str, name: &str) -> Self {
        Self::Global {
            module: module.to_owned(),
            name: name.to_owned(),
        }
    }

    /// Construct a `NEWOBJ` with the `dictitems` from a Python reduction.
    /// The items are applied in order before the optional state.
    #[must_use]
    pub fn newobj_with_dict_items(
        cls: Self,
        args: Vec<Self>,
        dict_items: Vec<(Self, Self)>,
        state: Option<Self>,
    ) -> Self {
        Self::NewObjWithDictItems {
            cls: Box::new(cls),
            args,
            dict_items,
            state: state.map(Box::new),
        }
    }

    /// `uuid.UUID`: `NEWOBJ` with state `{"int": …}` (`is_safe` is unknown
    /// for UUIDs built from text or bytes, so it is not in the state).
    #[must_use]
    pub fn uuid(value: u128) -> Self {
        let int = i128::try_from(value).map_or_else(
            // Above `i128::MAX`: 17 bytes, the last a zero sign byte.
            |_| {
                let mut data = value.to_le_bytes().to_vec();
                data.push(0);
                Self::Long(data)
            },
            Self::Int,
        );
        Self::NewObj {
            cls: Box::new(Self::global("uuid", "UUID")),
            args: Vec::new(),
            state: Some(Box::new(Self::Dict(vec![(Self::interned("int"), int)]))),
        }
    }

    /// A Django model instance as `Model.__reduce__` gives it:
    /// `model_unpickle((app_label, object_name))`, state `{"_state":
    /// ModelState{adding, db, fields_cache: {}}, fields…, "_django_version"}`.
    #[must_use]
    pub fn model(
        app_label: &str,
        object_name: &str,
        fields: Vec<(&str, Self)>,
        django_version: &str,
    ) -> Self {
        let model_state = Self::NewObj {
            cls: Box::new(Self::global("django.db.models.base", "ModelState")),
            args: Vec::new(),
            state: Some(Box::new(Self::Dict(vec![
                (Self::interned("adding"), Self::Bool(false)),
                // `DEFAULT_DB_ALIAS`, a code constant.
                (Self::interned("db"), Self::interned("default")),
                (Self::interned("fields_cache"), Self::Dict(Vec::new())),
            ]))),
        };
        let mut state = vec![(Self::interned("_state"), model_state)];
        state.extend(fields.into_iter().map(|(k, v)| (Self::interned(k), v)));
        state.push((Self::interned("_django_version"), Self::str(django_version)));
        Self::Reduce {
            callable: Box::new(Self::global("django.db.models.base", "model_unpickle")),
            args: vec![Self::Tuple(vec![
                Self::str(app_label),
                Self::str(object_name),
            ])],
            state: Some(Box::new(Self::Dict(state))),
        }
    }
}

const FRAME_SIZE_MIN: usize = 4;
const FRAME_SIZE_TARGET: usize = 64 * 1024;
const BATCHSIZE: usize = 1000;

struct Pickler {
    out: Vec<u8>,
    frame_start: usize,
    memo_len: u32,
    globals: HashMap<(String, String), u32>,
    modules: HashMap<String, u32>,
    interned: HashMap<String, u32>,
    /// Whether `FRAME` headers are written (not inside an [`edit`]).
    framed: bool,
}

/// `encode_long`: two's complement, little-endian, minimal.
fn long_bytes(x: i128) -> Vec<u8> {
    // `nbytes = (x.bit_length() >> 3) + 1`, `bit_length` of the magnitude.
    let magnitude_bits = 128 - x.unsigned_abs().leading_zeros();
    let nbytes = usize::try_from((magnitude_bits >> 3_u32) + 1)
        .unwrap_or(16)
        .min(16);
    let mut data = x.to_le_bytes()[..nbytes].to_vec();
    if x < 0 && nbytes > 1 && data[nbytes - 1] == 0xff && data[nbytes - 2] & 0x80 != 0 {
        data.pop();
    }
    data
}

impl Pickler {
    fn memoize(&mut self) -> u32 {
        self.out.push(0x94);
        let index = self.memo_len;
        self.memo_len += 1;
        index
    }

    fn get(&mut self, index: u32) {
        if let Ok(small) = u8::try_from(index) {
            self.out.extend([b'h', small]);
        } else {
            self.out.push(b'j');
            self.out.extend(index.to_le_bytes());
        }
    }

    /// `_Pickler_OpcodeBoundary`: commit the frame once it reaches the
    /// target size.
    fn boundary(&mut self) {
        if self.framed && self.out.len() - self.frame_start >= FRAME_SIZE_TARGET {
            self.commit_frame();
            self.frame_start = self.out.len();
        }
    }

    /// `_Pickler_CommitFrame`: a `FRAME` header before the frame's bytes
    /// (written only from `FRAME_SIZE_MIN` bytes on).
    fn commit_frame(&mut self) {
        let len = self.out.len() - self.frame_start;
        if len >= FRAME_SIZE_MIN {
            let mut header = vec![0x95];
            header.extend(u64::try_from(len).unwrap_or(u64::MAX).to_le_bytes());
            self.out.splice(self.frame_start..self.frame_start, header);
        }
    }

    fn save_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let len = bytes.len();
        if let Ok(short) = u8::try_from(len) {
            self.out.extend([0x8c, short]);
        } else if let Ok(medium) = u32::try_from(len) {
            self.out.push(b'X');
            self.out.extend(medium.to_le_bytes());
        } else {
            self.out.push(0x8d);
            self.out
                .extend(u64::try_from(len).unwrap_or(u64::MAX).to_le_bytes());
        }
        self.out.extend(bytes);
        self.memoize();
    }

    fn save_global(&mut self, module: &str, name: &str) {
        if let Some(&index) = self.globals.get(&(module.to_owned(), name.to_owned())) {
            self.get(index);
            return;
        }
        // `save_global` (protocol 4+): `STACK_GLOBAL` over the two strings.
        if let Some(&index) = self.modules.get(module) {
            self.get(index);
        } else {
            self.save_str(module);
            self.modules.insert(module.to_owned(), self.memo_len - 1);
        }
        self.save_str(name);
        self.out.push(0x93);
        let index = self.memoize();
        self.globals
            .insert((module.to_owned(), name.to_owned()), index);
    }

    fn save_items(&mut self, items: &[Obj], single: u8, many: u8) {
        if items.len() == 1 {
            self.save(&items[0]);
            self.out.push(single);
            return;
        }
        for chunk in items.chunks(BATCHSIZE) {
            self.out.push(b'(');
            for item in chunk {
                self.save(item);
            }
            self.out.push(many);
        }
    }

    fn save_dict_items(&mut self, items: &[(Obj, Obj)], exact_dict: bool) {
        for chunk in items.chunks(BATCHSIZE) {
            // CPython's exact dict path uses SETITEMS for a trailing
            // singleton batch. The reduction's iterator uses SETITEM.
            if let [(key, value)] = chunk
                && (!exact_dict || items.len() == 1)
            {
                self.save(key);
                self.save(value);
                self.out.push(b's');
            } else {
                self.out.push(b'(');
                for (key, value) in chunk {
                    self.save(key);
                    self.save(value);
                }
                self.out.push(b'u');
            }
        }
    }

    fn save_args(&mut self, args: &[Obj]) {
        self.save(&Obj::Tuple(args.to_vec()));
    }

    fn save_newobj(&mut self, cls: &Obj, args: &[Obj]) {
        self.save(cls);
        self.save_args(args);
        self.out.push(0x81);
        self.memoize();
    }

    fn save_state(&mut self, state: Option<&Obj>) {
        if let Some(state) = state {
            self.save(state);
            self.out.push(b'b');
        }
    }

    fn save(&mut self, obj: &Obj) {
        match obj {
            Obj::None => self.out.push(b'N'),
            Obj::Bool(true) => self.out.push(0x88),
            Obj::Bool(false) => self.out.push(0x89),
            Obj::Int(x) => {
                if let Ok(b) = u8::try_from(*x) {
                    self.out.extend([b'K', b]);
                } else if let Ok(w) = u16::try_from(*x) {
                    self.out.push(b'M');
                    self.out.extend(w.to_le_bytes());
                } else if let Ok(d) = i32::try_from(*x) {
                    self.out.push(b'J');
                    self.out.extend(d.to_le_bytes());
                } else {
                    self.save_long(&long_bytes(*x));
                }
            }
            Obj::Long(data) => self.save_long(data),
            Obj::Float(f) => {
                self.out.push(b'G');
                self.out.extend(f.to_be_bytes());
            }
            Obj::Str(s) => self.save_str(s),
            Obj::Interned(s) => {
                if let Some(&index) = self.interned.get(s) {
                    self.get(index);
                } else {
                    self.save_str(s);
                    self.interned.insert(s.clone(), self.memo_len - 1);
                }
            }
            Obj::Bytes(b) => {
                if let Ok(short) = u8::try_from(b.len()) {
                    self.out.extend([b'C', short]);
                } else if let Ok(medium) = u32::try_from(b.len()) {
                    self.out.push(b'B');
                    self.out.extend(medium.to_le_bytes());
                } else {
                    self.out.push(0x8e);
                    self.out
                        .extend(u64::try_from(b.len()).unwrap_or(u64::MAX).to_le_bytes());
                }
                self.out.extend(b);
                self.memoize();
            }
            Obj::Tuple(items) => match items.len() {
                0 => self.out.push(b')'),
                1..=3 => {
                    for item in items {
                        self.save(item);
                    }
                    self.out.push([0x85, 0x86, 0x87][items.len() - 1]);
                    self.memoize();
                }
                _ => {
                    self.out.push(b'(');
                    for item in items {
                        self.save(item);
                    }
                    self.out.push(b't');
                    self.memoize();
                }
            },
            Obj::List(items) => {
                self.out.push(b']');
                self.memoize();
                if !items.is_empty() {
                    self.save_items(items, b'a', b'e');
                }
            }
            Obj::Dict(items) => {
                self.out.push(b'}');
                self.memoize();
                self.save_dict_items(items, true);
            }
            Obj::Global { module, name } => self.save_global(module, name),
            Obj::NewObj { cls, args, state } => {
                self.save_newobj(cls, args);
                self.save_state(state.as_deref());
            }
            Obj::NewObjWithDictItems {
                cls,
                args,
                dict_items,
                state,
            } => {
                self.save_newobj(cls, args);
                self.save_dict_items(dict_items, false);
                self.save_state(state.as_deref());
            }
            Obj::Reduce {
                callable,
                args,
                state,
            } => {
                self.save(callable);
                self.save_args(args);
                self.out.push(b'R');
                self.memoize();
                self.save_state(state.as_deref());
            }
        }
        self.boundary();
    }

    fn save_long(&mut self, data: &[u8]) {
        if let Ok(n) = u8::try_from(data.len()) {
            self.out.extend([0x8a, n]);
        } else {
            self.out.push(0x8b);
            self.out
                .extend(u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        }
        self.out.extend(data);
    }
}

/// `pickle.dumps(obj, protocol=5)`.
#[must_use]
pub fn dumps(obj: &Obj) -> Vec<u8> {
    let mut p = Pickler {
        out: vec![0x80, 5],
        frame_start: 2,
        memo_len: 0,
        globals: HashMap::new(),
        modules: HashMap::new(),
        interned: HashMap::new(),
        framed: true,
    };
    p.save(obj);
    p.out.push(b'.');
    p.commit_frame();
    p.out
}

/// A change to the top-level dict of a stored pickle, as Python would make
/// it on the unpickled object.
#[derive(Debug, Clone, PartialEq)]
pub enum Edit {
    /// `d[key].append(item)` for each item (the list must exist).
    Append { key: String, items: Vec<Obj> },
    /// `d[key] = value`: a new key is added last, an existing one keeps its
    /// place.
    Set { key: String, value: Obj },
}

/// Why a pickle could not be edited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    Read(crate::Error),
    /// The pickle is not a dict, or an edited value is not what the edit
    /// needs (a memoized list for [`Edit::Append`]).
    Shape(&'static str),
}

/// Apply `edits` to the dict pickled in `data`, keeping every original
/// object as it was pickled.
///
/// The original opcodes stay (without their optional `FRAME` headers and
/// `STOP`), so the dict is on top of the stack; the edits follow as opcodes
/// on it, with memo indices after the original's, and a new `STOP`.
/// Unpickled, the result is the original dict with the edits applied.
///
/// # Errors
///
/// [`EditError`] for an unreadable pickle or an edit it cannot express.
pub fn edit(data: &[u8], edits: &[Edit]) -> Result<Vec<u8>, EditError> {
    edit_omitting(data, edits, &[])
}

/// Omit keys from the top-level dict, then apply `edits`. Retained memoized
/// objects are reused without re-encoding their contents.
///
/// # Errors
///
/// [`EditError`] for unreadable input or an unsupported root dict shape.
pub fn edit_omitting(data: &[u8], edits: &[Edit], omit: &[&str]) -> Result<Vec<u8>, EditError> {
    let loaded = crate::load(data).map_err(EditError::Read)?;
    if !matches!(loaded.value, crate::Value::Dict(_)) || loaded.depth != 0 {
        return Err(EditError::Shape("not a dict pickle"));
    }
    let mut out = Vec::with_capacity(data.len() + 256);
    let mut pos = 0;
    for &frame in &loaded.frames {
        out.extend(&data[pos..frame]);
        pos = frame + 9;
    }
    out.extend(&data[pos..loaded.stop]);
    let mut p = Pickler {
        out,
        frame_start: 0,
        memo_len: u32::try_from(loaded.memo.len()).map_err(|_| EditError::Shape("memo size"))?,
        globals: HashMap::new(),
        modules: HashMap::new(),
        interned: HashMap::new(),
        framed: false,
    };
    if !omit.is_empty() {
        project_dict(&mut p, &loaded, omit)?;
    }
    for change in edits {
        match change {
            Edit::Append { key, items } => {
                let Some(crate::Value::List(list)) = loaded.value.get(key) else {
                    return Err(EditError::Shape("append target is not a list"));
                };
                let index = loaded
                    .memo
                    .iter()
                    .filter(|(_, value)| {
                        matches!(value, crate::Value::List(other) if std::rc::Rc::ptr_eq(other, &list))
                    })
                    .map(|(index, _)| *index)
                    .min()
                    .ok_or(EditError::Shape("append target is not memoized"))?;
                p.get(u32::try_from(index).map_err(|_| EditError::Shape("memo index"))?);
                for item in items {
                    p.save(item);
                    p.out.push(b'a');
                }
                p.out.push(b'0');
            }
            Edit::Set { key, value } => {
                p.save_str(key);
                p.save(value);
                p.out.push(b's');
            }
        }
    }
    p.out.push(b'.');
    Ok(p.out)
}

fn project_dict(p: &mut Pickler, loaded: &crate::Loaded, omit: &[&str]) -> Result<(), EditError> {
    use crate::Value as P;

    let P::Dict(root) = &loaded.value else {
        return Err(EditError::Shape("not a dict pickle"));
    };
    let root_aliases = loaded
        .memo
        .values()
        .filter(|value| matches!(value, P::Dict(dict) if std::rc::Rc::ptr_eq(dict, root)))
        .count();
    if std::rc::Rc::strong_count(root) != root_aliases + 1 {
        return Err(EditError::Shape("dict is referenced by another value"));
    }
    let mut memo_nodes = HashMap::<usize, u64>::new();
    for (&index, value) in &loaded.memo {
        if let Some(id) = crate::node_id(value) {
            memo_nodes
                .entry(id)
                .and_modify(|previous| *previous = (*previous).min(index))
                .or_insert(index);
        }
    }
    p.out.extend_from_slice(b"0}");
    for (key, value) in root.borrow().iter() {
        let key = key
            .as_str()
            .ok_or(EditError::Shape("non-string dict key"))?;
        if omit.contains(&key) {
            continue;
        }
        p.save_str(key);
        if let Some(index) = crate::node_id(value).and_then(|id| memo_nodes.get(&id)) {
            p.get(u32::try_from(*index).map_err(|_| EditError::Shape("memo index"))?);
        } else {
            let scalar = match value {
                P::None => Obj::None,
                P::Bool(value) => Obj::Bool(*value),
                P::Int(value) => Obj::Int(*value),
                P::BigInt(value) => Obj::Long(value.clone()),
                P::Float(value) => Obj::Float(*value),
                P::Str(value) => Obj::str(value),
                P::Bytes(value) => Obj::Bytes(value.clone()),
                _ => return Err(EditError::Shape("unmemoized dict value")),
            };
            p.save(&scalar);
        }
        p.out.push(b's');
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn edit_omitting_keeps_dict_subclasses_inside_history() {
        use super::{Edit, Obj, dumps, edit_omitting};
        use crate::Value as P;

        let query = Obj::newobj_with_dict_items(
            Obj::global("django.http.request", "QueryDict"),
            Vec::new(),
            vec![(Obj::str("scope"), Obj::List(vec![Obj::str("openid")]))],
            None,
        );
        let input = dumps(&Obj::Dict(vec![
            (Obj::str("plan"), Obj::Int(1)),
            (Obj::str("get"), Obj::str("old query")),
            (Obj::str("history"), Obj::List(vec![query])),
            (Obj::str("expiry"), Obj::Int(60)),
        ]));
        let edited = edit_omitting(
            &input,
            &[Edit::Append {
                key: "history".to_owned(),
                items: vec![Obj::str("completed")],
            }],
            &["plan", "get"],
        )
        .expect("edit session");
        let dict = crate::loads(&edited).expect("read session");
        assert!(dict.get("plan").is_none());
        assert!(dict.get("get").is_none());
        assert!(matches!(dict.get("expiry"), Some(P::Int(60))));
        let history = dict
            .get("history")
            .and_then(|list| list.items())
            .expect("history list");
        let [P::Object(query), P::Str(completed)] = history.as_slice() else {
            panic!("history contains the original query and the appended stage");
        };
        assert_eq!(completed, "completed");
        assert_eq!(query.borrow().dict_items[0].0.as_str(), Some("scope"));
    }

    #[test]
    fn edit_appends_and_sets_on_the_original_objects() {
        use super::{Edit, Obj, dumps, edit};
        let history = Obj::List(vec![Obj::str("first")]);
        let original = dumps(&Obj::Dict(vec![
            (Obj::str("authentik/flows/history"), history),
            (Obj::str("kept"), Obj::Int(1)),
        ]));
        let edited = edit(
            &original,
            &[
                Edit::Append {
                    key: "authentik/flows/history".to_owned(),
                    items: vec![Obj::str("second"), Obj::global("uuid", "UUID")],
                },
                Edit::Set {
                    key: "kept".to_owned(),
                    value: Obj::Int(2),
                },
                Edit::Set {
                    key: "new".to_owned(),
                    value: Obj::None,
                },
            ],
        )
        .expect("edit");
        let value = crate::loads(&edited).expect("edited pickle");
        let history = value
            .get("authentik/flows/history")
            .and_then(|h| h.items())
            .expect("history");
        assert_eq!(history.len(), 3);
        assert_eq!(history[1].as_str(), Some("second"));
        assert!(matches!(value.get("kept"), Some(crate::Value::Int(2))));
        assert!(matches!(value.get("new"), Some(crate::Value::None)));
        assert!(matches!(&*value, crate::Value::Dict(items) if items.borrow().len() == 4));
    }

    use super::*;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../testdata/write_vectors.json")).expect("vectors")
    }

    fn check(name: &str, obj: &Obj) {
        let v = vectors();
        let expected = v[name].as_str().expect(name);
        assert_eq!(hex::encode(dumps(obj)), expected, "{name}");
    }

    fn ints(values: &[i128]) -> Obj {
        Obj::List(values.iter().map(|&v| Obj::Int(v)).collect())
    }

    #[test]
    fn scalars_and_containers_match_cpython() {
        check("none", &Obj::None);
        check("true", &Obj::Bool(true));
        check(
            "ints",
            &ints(&[
                0,
                1,
                255,
                256,
                65_535,
                65_536,
                -1,
                -5,
                (1_i128 << 31_u32) - 1,
                -(1_i128 << 31_u32),
                1_i128 << 31_u32,
                -(1_i128 << 31_u32) - 1,
                1_i128 << 63_u32,
                -(1_i128 << 63_u32),
                1_i128 << 100_u32,
                -(1_i128 << 100_u32),
            ]),
        );
        check(
            "floats",
            &Obj::List(vec![
                Obj::Float(0.0_f64),
                Obj::Float(-0.0_f64),
                Obj::Float(1.5_f64),
                Obj::Float(1e300_f64),
            ]),
        );
        check(
            "strs",
            &Obj::List(vec![
                Obj::str(""),
                Obj::str("a"),
                Obj::str("\u{e9}\u{1f600}"),
                Obj::Str("x".repeat(300)),
            ]),
        );
        check(
            "bytes",
            &Obj::List(vec![
                Obj::Bytes(Vec::new()),
                Obj::Bytes(b"ab".to_vec()),
                Obj::Bytes(vec![b'y'; 300]),
            ]),
        );
        check(
            "tuples",
            &Obj::List(vec![
                Obj::Tuple(Vec::new()),
                Obj::Tuple(vec![Obj::Int(1)]),
                Obj::Tuple(vec![Obj::Int(1), Obj::Int(2)]),
                Obj::Tuple(vec![Obj::Int(1), Obj::Int(2), Obj::Int(3)]),
                Obj::Tuple(vec![Obj::Int(1), Obj::Int(2), Obj::Int(3), Obj::Int(4)]),
            ]),
        );
        check(
            "nested",
            &Obj::Dict(vec![
                (Obj::str("a"), ints(&[1])),
                (Obj::str("b"), Obj::Dict(Vec::new())),
                (Obj::str("c"), Obj::Dict(vec![(Obj::str("x"), Obj::Int(1))])),
                (Obj::str("d"), Obj::List(Vec::new())),
            ]),
        );
        check("uuid_small", &Obj::uuid(12_345));
        check("uuid_big", &Obj::uuid(u128::MAX));
        check("biglist", &ints(&(0..1001).collect::<Vec<_>>()));
    }

    #[test]
    fn model_instance_matches_django() {
        let uuid = u128::from_str_radix("7d27b0360e324a3ba0328e5dce554978", 16).expect("hex");
        let tenant = Obj::model(
            "authentik_tenants",
            "Tenant",
            vec![
                ("tenant_uuid", Obj::uuid(uuid)),
                ("schema_name", Obj::str("public")),
                ("name", Obj::str("Default")),
                ("ready", Obj::Bool(true)),
                (
                    "avatars",
                    Obj::str("attributes.m7.avatar,gravatar,initials"),
                ),
                ("default_user_change_name", Obj::Bool(true)),
                ("default_user_change_email", Obj::Bool(false)),
                ("default_user_change_username", Obj::Bool(false)),
                ("event_retention", Obj::str("days=365")),
                ("reputation_lower_limit", Obj::Int(-5)),
                ("reputation_upper_limit", Obj::Int(5)),
                ("footer_links", Obj::List(Vec::new())),
                ("gdpr_compliance", Obj::Bool(true)),
                ("impersonation", Obj::Bool(true)),
                ("impersonation_require_reason", Obj::Bool(true)),
                ("default_token_duration", Obj::str("minutes=30")),
                ("default_token_length", Obj::Int(60)),
                ("pagination_default_page_size", Obj::Int(20)),
                ("pagination_max_page_size", Obj::Int(100)),
                ("flags", Obj::Dict(Vec::new())),
            ],
            "5.2.17",
        );
        check("tenant", &Obj::Dict(vec![(Obj::str("tenant"), tenant)]));
    }

    #[test]
    fn query_dict_matches_django_session_storage() {
        // Pickle protocol 5 from authentik 2026.2.7 (Django 5.2.17).
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/query_dict_vectors.json"))
                .expect("Django QueryDict fixtures");
        let check = |name: &str, entries: &[(&str, &[&str])], encoding: &str, mutable| {
            let (dict_items, data) = entries
                .iter()
                .map(|(key, values)| {
                    // QueryDict shares each key and last value between the
                    // NEWOBJ dict items and the multivalue lists in _data.
                    let (last, earlier) = values.split_last().expect("query values");
                    let key = Obj::interned(key);
                    let last = Obj::interned(last);
                    let values = earlier
                        .iter()
                        .map(|value| Obj::str(value))
                        .chain(std::iter::once(last.clone()))
                        .collect();
                    ((key.clone(), last), (key, Obj::List(values)))
                })
                .unzip();
            let query = Obj::newobj_with_dict_items(
                Obj::global("django.http.request", "QueryDict"),
                Vec::new(),
                dict_items,
                Some(Obj::Dict(vec![
                    (Obj::interned("_encoding"), Obj::str(encoding)),
                    (Obj::interned("_mutable"), Obj::Bool(mutable)),
                    (Obj::interned("_data"), Obj::Dict(data)),
                ])),
            );
            let session = Obj::Dict(vec![(Obj::str("authentik/flows/get"), query)]);
            assert_eq!(
                hex::encode(dumps(&session)),
                fixture[name].as_str().expect("pickle hex"),
                "{name} Django QueryDict",
            );
        };
        check("empty", &[], "utf-8", false);
        check("next", &[("next", &["/"])], "utf-8", false);
        check(
            "multiple",
            &[("next", &["/"]), ("choice", &["a", "b"]), ("empty", &[""])],
            "iso-8859-1",
            true,
        );
    }

    #[test]
    fn flow_plan_matches_django_storage() {
        use crate::Value;

        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/flow_plan_vectors.json"))
                .expect("Django flow plan fixtures");
        let flow_pk = fixture["flow_pk"].as_str().expect("flow PK");
        let django_version = fixture["django_version"].as_str().expect("Django version");
        let fields = fixture["binding_fields"]
            .as_array()
            .expect("Django binding fields")
            .iter()
            .map(|field| {
                let name = field[0].as_str().expect("binding field name");
                let value = match &field[1] {
                    serde_json::Value::String(hex)
                        if name.ends_with("_id") || name.ends_with("_uuid") =>
                    {
                        Obj::uuid(u128::from_str_radix(hex, 16).expect("binding UUID"))
                    }
                    serde_json::Value::String(text) => Obj::str(text),
                    serde_json::Value::Bool(value) => Obj::Bool(*value),
                    serde_json::Value::Number(number) => {
                        Obj::Int(i128::from(number.as_i64().expect("binding integer")))
                    }
                    _ => panic!("unexpected binding field {name}"),
                };
                (name, value)
            })
            .collect();
        let binding = flow_stage_binding(fields, django_version);
        let marker = Obj::NewObj {
            cls: Box::new(Obj::global("authentik.flows.markers", "StageMarker")),
            args: Vec::new(),
            state: None,
        };

        for (name, bindings, markers) in [
            ("empty", vec![], vec![]),
            ("ordinary", vec![binding], vec![marker]),
        ] {
            let expected = hex::decode(fixture[name].as_str().expect("pickle hex"))
                .expect("reference plan bytes");
            let decoded = crate::loads(&expected).expect("decode reference plan");
            let Value::Object(plan) = &*decoded else {
                panic!("expected FlowPlan object");
            };
            let plan = plan.borrow();
            assert!(matches!(
                &plan.callable,
                Value::Global { module, name }
                    if module == "authentik.flows.planner" && name == "FlowPlan"
            ));
            let Some(Value::Tuple(state)) = plan.state.as_ref() else {
                panic!("expected FlowPlan slot state");
            };
            let [Value::None, slots] = state.as_slice() else {
                panic!("expected slots without a __dict__");
            };
            assert!(matches!(slots.get("flow_pk"), Some(Value::Str(id)) if id == flow_pk));
            let stored_bindings = slots
                .get("bindings")
                .and_then(|v| v.items())
                .expect("bindings");
            let stored_markers = slots
                .get("markers")
                .and_then(|v| v.items())
                .expect("markers");
            assert_eq!(stored_bindings.len(), bindings.len());
            assert_eq!(stored_markers.len(), markers.len());
            assert!(
                matches!(slots.get("context"), Some(Value::Dict(entries)) if entries.borrow().is_empty())
            );

            let output = Obj::NewObj {
                cls: Box::new(Obj::global("authentik.flows.planner", "FlowPlan")),
                args: Vec::new(),
                state: Some(Box::new(Obj::Tuple(vec![
                    Obj::None,
                    Obj::Dict(vec![
                        (Obj::interned("flow_pk"), Obj::str(flow_pk)),
                        (Obj::interned("bindings"), Obj::List(bindings)),
                        (Obj::interned("context"), Obj::Dict(Vec::new())),
                        (Obj::interned("markers"), Obj::List(markers)),
                    ]),
                ]))),
            };
            assert_eq!(dumps(&output), expected, "{name} Django plan");
        }
    }

    fn flow_stage_binding(fields: Vec<(&str, Obj)>, django_version: &str) -> Obj {
        let model_state = Obj::NewObj {
            cls: Box::new(Obj::global("django.db.models.base", "ModelState")),
            args: Vec::new(),
            // The foreign-key descriptors initialize the cache during from_db().
            state: Some(Box::new(Obj::Dict(vec![
                (Obj::interned("fields_cache"), Obj::Dict(Vec::new())),
                (Obj::interned("adding"), Obj::Bool(false)),
                (Obj::interned("db"), Obj::interned("default")),
            ]))),
        };
        let mut state = vec![(Obj::interned("_state"), model_state)];
        state.extend(
            fields
                .into_iter()
                .map(|(name, value)| (Obj::interned(name), value)),
        );
        state.push((Obj::interned("_django_version"), Obj::str(django_version)));
        Obj::Reduce {
            callable: Box::new(Obj::global("django.db.models.base", "model_unpickle")),
            args: vec![Obj::Tuple(vec![
                Obj::str("authentik_flows"),
                Obj::str("FlowStageBinding"),
            ])],
            state: Some(Box::new(Obj::Dict(state))),
        }
    }
}
