# Streams

Who works on what ([PARALLEL_PLAN.md](../PARALLEL_PLAN.md)). A session edits
only its stream's paths and the small core pull requests it opened. Progress
goes in the stream's own file; `CHECKPOINT.md` keeps only an index.

| Stream | Notes | Owns | Session, branch | Current batch |
| --- | --- | --- | --- | --- |
| PF. Foundation | [PF-foundation.md](PF-foundation.md) | `rust/crates/ak-api/src/endpoint.rs`, `build.rs`, `tests/suites.d/`, `.github/workflows/gate.yml`, `docs/streams/`, `changelog.d/` | coordinator, `main` | PF.1–PF.4 landed; PF.5 (merge queue) is a repository setting |
| A. Health and outposts | [A-outposts.md](A-outposts.md) | `views/outposts/`, `views/health/`, `tests/outposts/` | free | — |
| B. Login stages | [B-login.md](B-login.md) | `views/flow_*`, `views/oauth2_authorize.rs`, `tests/executor/` | coordinator, `main` | application-started login, mixed pods, cold-cache authorize |
| C. Worker actors | [C-worker.md](C-worker.md) | `ak-worker/src/actors/`, `tests/worker/` | free | — |
| D. Admin CRUD generator | [D-crud.md](D-crud.md) | `scripts/gen_crud/`, `views/generated/`, `tests/api/generated/` | free | — |
| E. Protocols | [E-protocols.md](E-protocols.md) | `views/saml/`, `views/sources/`, `crates/ak-blueprints/` | free (after one of A–D) | — |
| F. Expressions | [F-expressions.md](F-expressions.md) | `crates/ak-expr/` | free | — |

## Adding an endpoint

Declare it in the view module that answers it; nothing else changes:

```rust
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[crate::endpoint::Endpoint::new(
    crate::endpoint::Path::Detail("/api/v3/core/widgets/", &["some_action"]),
    &["GET"],
    "core_widgets",
    crate::endpoint::serve!(|ctx, req, query, param| retrieve(ctx, req, query, param).await),
)];
```

`build.rs` collects every module under `src/views/` (folders included) that
starts a line with `pub(crate) const ENDPOINTS: &[`. The module still needs
its `mod` line in its parent; a stream's folder declares its own submodules
in its `mod.rs`. Unit tests fail when two endpoints answer one method and
path. Add the new paths to `src/endpoint_samples.rs` and their expected
`handles` lines to `src/testdata/handles.txt`.

## Adding a gate group

A new `tests/suites.d/NN-<name>.env` (see its README). `scripts/full-gate.sh`
and the `gate` workflow both pick it up.

## Changelog entries

One file per branch in `changelog.d/<branch>.md`, under the Keep a
Changelog headings (`### Added`, `### Fixed`, …). The release joins them
into `CHANGELOG.md` and deletes them.
