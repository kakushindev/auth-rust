# PF. Foundation for parallel work

[PARALLEL_PLAN.md](../PARALLEL_PLAN.md), step 0.

## 2026-12-17

- **PF.1 Distributed registration** (`rust/crates/ak-api/src/endpoint.rs`,
  `build.rs`): the `Route` enum, `route()`, the `handles()` match and the
  dispatch match in `lib.rs` are gone. 25 view modules each declare
  `pub(crate) const ENDPOINTS` (76 endpoints: path shape, methods, served
  route name, handler, `tenant_first`, `modifies_session`); `build.rs`
  collects them. The executor, invalidation and authorize paths keep their
  own entry points (they take the throttle probe). Unit tests: at most one
  endpoint per method and path over 906 sampled pairs, and `handles` equal
  to the old central table on every pair (`src/testdata/handles.txt`,
  recorded from the code before the change). Worker actors are not moved
  yet (`ak-worker` lists 9 actors in one place; stream C does it first).
- **PF.2 Gate groups** in `tests/suites.d/NN-<name>.env`; `full-gate.sh`
  loops over them.
- **PF.3 Notes per stream** in `docs/streams/`, changelog entries in
  `changelog.d/<branch>.md` (`docs/RELEASING.md` step 3).
- **PF.4 The gate in CI** (`.github/workflows/gate.yml`): the candidate
  binary and schema guard once, then one runner per `tests/suites.d` group
  with a fresh reference stack from the pinned image. `ci.yml` accepts a
  release tag with a green `gate` run on its commit, or `gate/passed.json`
  for its tree. First run on GitHub not yet observed (disk and time).
- **PF.5 Merge queue**: a repository setting (branch protection on `main`
  with the `gate` checks required, then the merge queue). Owner's decision,
  not changed.
