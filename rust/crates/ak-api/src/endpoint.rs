//! Each view module declares the routes it answers in its own
//! `pub(crate) const ENDPOINTS: &[Endpoint]`. `build.rs` collects every such
//! list under `src/views/`, so a new endpoint adds files and edits no shared
//! line (`docs/PARALLEL_PLAN.md`, step 0).
//!
//! A path belongs to at most one [`Path`] shape (the unit tests check the
//! ported ones), so the order of the lists does not matter. A method the
//! shape's endpoints do not list is Django's.

use std::pin::Pin;

use crate::{Answer, Context, Decline, drf::ApiRequest, py::QueryDict};

/// A handler: the request, its query and the path's parameter (a primary
/// key or slug), if the path has one.
pub(crate) type Serve =
    for<'a> fn(
        &'a Context<'a>,
        &'a ApiRequest<'a>,
        &'a QueryDict,
        &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, Decline>> + Send + 'a>>;

/// The paths of an endpoint.
#[derive(Clone, Copy)]
pub(crate) enum Path {
    Exact(&'static str),
    /// `DefaultRouter`'s list route of a viewset.
    List(&'static str),
    /// Its detail route `prefix{pk}/`, where `pk` matches `[^/.]+` and is
    /// none of the viewset's `detail=False` actions, which the router lists
    /// before the detail route.
    Detail(&'static str, &'static [&'static str]),
    /// A path and its one parameter.
    Param(fn(&str) -> Option<&str>),
}

impl Path {
    /// The parameter when `path` is one of these paths (`""` without one).
    pub(crate) fn matches(self, path: &str) -> Option<&str> {
        match self {
            Self::Exact(exact) => (path == exact).then_some(""),
            Self::List(prefix) => (path == prefix).then_some(""),
            Self::Detail(prefix, actions) => {
                let pk = path.strip_prefix(prefix)?.strip_suffix('/')?;
                (!pk.is_empty() && !pk.contains(['/', '.']) && !actions.contains(&pk)).then_some(pk)
            }
            Self::Param(matches) => matches(path),
        }
    }
}

pub(crate) struct Endpoint {
    pub(crate) path: Path,
    pub(crate) methods: &'static [&'static str],
    /// The route label of the served counter.
    pub(crate) name: &'static str,
    pub(crate) serve: Serve,
    /// The `OAuth2` views resolve the tenant before the session middleware.
    pub(crate) tenant_first: bool,
    /// `user_me` marks the session modified after a 200.
    pub(crate) modifies_session: bool,
}

impl Endpoint {
    pub(crate) const fn new(
        path: Path,
        methods: &'static [&'static str],
        name: &'static str,
        serve: Serve,
    ) -> Self {
        Self {
            path,
            methods,
            name,
            serve,
            tenant_first: false,
            modifies_session: false,
        }
    }

    pub(crate) const fn tenant_first(self) -> Self {
        Self {
            tenant_first: true,
            ..self
        }
    }

    pub(crate) const fn modifies_session(self) -> Self {
        Self {
            modifies_session: true,
            ..self
        }
    }
}

/// Every view module's endpoints.
pub(crate) const ALL: &[&[Endpoint]] = include!(concat!(env!("OUT_DIR"), "/endpoints.rs"));

/// The endpoint answering `method path`, and the path's parameter.
pub(crate) fn find<'p>(method: &str, path: &'p str) -> Option<(&'static Endpoint, &'p str)> {
    ALL.iter()
        .flat_map(|list| list.iter())
        .find_map(|endpoint| {
            let param = endpoint.path.matches(path)?;
            endpoint
                .methods
                .contains(&method)
                .then_some((endpoint, param))
        })
}

/// A handler from an `async fn` expression over `ctx`, `req`, `query`, `param`.
macro_rules! serve {
    (|$ctx:ident, $req:ident, $query:ident, $param:ident| $body:expr) => {{
        fn serve<'a>(
            $ctx: &'a $crate::Context<'a>,
            $req: &'a $crate::drf::ApiRequest<'a>,
            $query: &'a $crate::py::QueryDict,
            $param: &'a str,
        ) -> ::std::pin::Pin<
            Box<
                dyn ::std::future::Future<Output = Result<$crate::Answer, $crate::Decline>>
                    + Send
                    + 'a,
            >,
        > {
            // Not every handler reads every input.
            let _ = (&$ctx, &$req, &$query, &$param);
            Box::pin(async move { $body })
        }
        const SERVE: $crate::endpoint::Serve = serve;
        SERVE
    }};
}
pub(crate) use serve;

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use crate::endpoint_samples::{METHODS, paths};

    /// At most one endpoint answers a method and path, so the lists'
    /// order decides nothing.
    #[test]
    fn one_endpoint_per_method_and_path() {
        for path in paths() {
            for method in METHODS {
                let answering: Vec<_> = super::ALL
                    .iter()
                    .flat_map(|list| list.iter())
                    .filter(|e| e.path.matches(&path).is_some() && e.methods.contains(method))
                    .map(|e| e.name)
                    .collect();
                assert!(answering.len() <= 1, "{method} {path}: {answering:?}");
            }
        }
    }

    /// `handles` as the central route table answered it before the
    /// endpoints moved into their modules (`testdata/handles.txt`).
    #[test]
    fn routes_are_the_central_tables() {
        let expected = include_str!("testdata/handles.txt");
        let mut actual = String::new();
        for path in paths() {
            for method in METHODS {
                if crate::handles(method, &path) {
                    writeln!(actual, "{method} {path}").expect("a string");
                }
            }
        }
        assert_eq!(actual, expected);
    }
}
