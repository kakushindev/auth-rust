# Parallel porting plan

How several sessions port Gapura at the same time without waiting on each
other to write code. Written 2026-12-11; scope and order still come from
[MIGRATION_PLAN.md](MIGRATION_PLAN.md).

## What forces sequential work today

| Bottleneck | Where | Effect |
| --- | --- | --- |
| Central route table | `rust/crates/ak-api/src/lib.rs` (`Route` enum, `route()`, `handles()`, `serve`), `views/mod.rs` | Every new endpoint edits the same lines: two branches always conflict. |
| Central actor list | `rust/crates/ak-worker/src/lib.rs` (`actors`) | Same, for worker actors. |
| One checkpoint, one changelog | `CHECKPOINT.md` (800+ lines), `CHANGELOG.md`, `gate/passed.json` | Every batch appends to the same files. |
| One gate at a time | the Docker lock on this Mac (8 CPU, 7.7 GiB) | A gate takes 20–40 min; parallel sessions queue behind it. |
| Shared core | `drf.rs`, `session.rs`, `write.rs`, `ak-pickle`, `ak-auth` | A change there touches every stream. |

## Step 0: foundation (sequential, once, about 2–4 days)

Nothing below can run in parallel until these land on `main`.

1. **Distributed registration.** Each view module declares its own routes
   (path pattern, methods, handler) in a `linkme` distributed slice;
   `lib.rs` only walks the slice. Worker actors register the same way. A new
   endpoint or actor then adds files and edits no shared line. The full
   differential gate must show the refactor changes nothing (0 differences,
   same served counts).
2. **Folders per stream.** `views/<area>/` and `tests/<suite>/` per stream;
   `full-gate.sh` and `run.sh` pick suites up from `tests/suites.d/*.sh`
   instead of a fixed list.
3. **Notes per stream.** `docs/streams/<stream>.md` replaces appending to
   `CHECKPOINT.md` (which keeps a short index); changelog entries go to
   `changelog.d/<branch>.md` and are joined at release.
4. **The gate in CI.** A `gate` workflow on every pull request: build the
   candidate binary, start the reference stack from the pinned image,
   generate the fixture (bootstrap and `populate.py`, as `run.sh` does now),
   and run the four groups (api, flows, identification, worker) as four
   parallel jobs. GitHub-hosted runners for a public repository have 4 vCPU
   and 16 GB each, free. Every pull request is gated on its own runners, so
   gates no longer queue. A release tag requires the gate check green on
   that commit (replaces `gate/passed.json`). Risk: 14 GB of runner disk for
   the toolchain image plus three stacks; measure on the first run.
5. **Merge queue on `main`.** A branch gated against an older `main` is
   gated again on the merged result before it lands, so two green pull
   requests cannot combine into a red `main`.

## Streams (parallel after step 0)

Each stream is one session in its own worktree and branch, opening a pull
request per batch. Streams own disjoint folders; ordered by production
traffic (24 h on apps.mysoc.id, 2026-12-11: 94.5 % health probes, 3.5 %
outpost API and websockets, 1.5 % users).

| Stream | Scope (plan phase) | Owns | Depends on |
| --- | --- | --- | --- |
| **A. Health and outposts** | `/-/health/*` (still checking Django while it serves), outpost API (`outposts/instances`, `outposts/proxy`), outpost websocket (P4) | `views/outposts/`, `views/health/`, `tests/outposts/` | step 0 |
| **B. Login stages** | explicit consent, authenticator validate, TOTP, static, WebAuthn, prompt, user write, deny, redirect (P3 rest, M10) | `views/flows/stages/`, `tests/executor/` | step 0 |
| **C. Worker actors** | the 32 remaining non-Enterprise actors (P5, M13) | `ak-worker/src/actors/`, `tests/worker/` | step 0 |
| **D. Admin CRUD generator** | a generator that reads each serializer and viewset from the reference image and emits the engine spec; then the ~1,000 admin operations in batches (P8, M16) | `scripts/gen_crud/`, `views/generated/`, `tests/api/generated/` | step 0 |
| **E. Protocols** | SAML provider, OAuth/SAML/LDAP sources, SCIM, blueprints (P7, M12, M14) | `views/saml/`, `views/sources/`, `crates/ak-blueprints/` | step 0; starts when one of A–D finishes |
| **F. Expressions** | the Python-subset expression engine for admin-written policies and property mappings, with its corpus differential (P6, M9b; R1 decided: full Rust, no embedded CPython) | `crates/ak-expr/` | step 0 |

Rules:

- **Shared core changes go first, small.** A stream that needs a change in
  `drf.rs`, `session.rs`, `ak-pickle` or another shared crate opens a
  separate small pull request with only that change. It merges fast; the
  other streams rebase.
- **Claims.** `docs/streams/MAP.md` lists each stream's session, branch,
  owned paths and current batch. A session edits only its paths and the
  core pull requests it opened.
- **Merging stays the owner's.** A green gate makes a pull request ready;
  the owner merges (or enables auto-merge after the gate, if the owner
  chooses).
- **Releases from `main`.** A tag when `main` has gated changes worth
  shipping; Flux moves the canary.

## Capacity

- This Mac: at most 3 sessions writing code at once (each Rust build in the
  toolchain container takes 2–3 GB). Local runs stay for quick checks
  (`cargo clippy`, unit tests, one suite); the full gate runs in CI.
- More than 3 streams: run sessions in the cloud or on another machine.
  `home-bm-hlp01` (12 CPU, 18 GiB, mostly idle) could host a self-hosted
  runner or remote sessions. It is a production cluster node, so that is an
  owner decision.

## Expected effect

Sequential estimate (2026-12-11): 27–44 weeks to 100 %. With step 0 and
four streams: roughly 12–20 weeks. The limits are the shared core changes,
the owner's review and merge rate, and stream E starting late.

## Decisions for the owner

1. Equivalence bar: whether error texts that no client reads may differ, or
   stay byte-identical.
2. Merging: the owner merges each pull request, or auto-merge after a green
   gate.
3. Number of parallel sessions, and whether `home-bm-hlp01` may run CI jobs.

## Phases and milestones

Every stream maps to the P phases and M milestones of
[MIGRATION_PLAN.md](MIGRATION_PLAN.md): A = P4 (M15), B = P3 rest (M9, M10,
M11), C = P5 (M13), D = P8 (M8 rest, M16), E = P7 (M12, M14, M15), F = P6
(M9b); step 0 is phase PF. Streams record progress in
`docs/streams/<stream>.md`; only the coordinating session updates the State
columns of the plan, at merge or release.
