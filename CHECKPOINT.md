# Checkpoint

Durable resume point for the authentik → Rust rewrite.

## Active priority — 2026-12-07

Resume on `main` after merging P3 Batch 58 (`claude/p3-oauth2-authorize-73bfa8`, native silent OAuth2 `authorize`) and P5 (`claude/p5-worker-actors-8ddc29`, `authentik native-worker`) onto the gated `022fb6c`. The combined gate result is recorded under "Merge gate" below. Only one three-stack differential or heavy toolchain build may run on the host at a time (7.7 GiB): take the atomic lock `mkdir ~/.cache/ak-docker-lock`, release it with `rm -rf`.

### Streams (from 2026-12-17)

Progress is now written per stream in `docs/streams/` ([MAP](docs/streams/MAP.md)); this file keeps an index. Latest: [PF foundation](docs/streams/PF-foundation.md) (distributed endpoints, `tests/suites.d`, the `gate` workflow), [B login](docs/streams/B-login.md) Batch 61 (an application's login, mixed pods, cold-cache authorize).

### Batch 60 — a wrong password, natively, 2026-12-10

- `v0.1.1` is released: both CI runs green, GitHub Release published, apps.mysoc.id ready 200. The canary pod runs `gapura:0.1.1` (Flux, 15:41 UTC; checked from the cluster).
- `flow_password::wrong_password`: the masked `login_failed` event, one point off the reputation (`flow_login::update_score`, shared with the login), the same challenge with `response_errors`, the session's data unchanged. Only for `invalid_response_action = retry`. It declines when another backend could accept the password (an enabled Kerberos source, a matching app password, an unknown backend), and rolls back and leaves to Django the attempt that reaches `failed_attempts_before_cancel`.
- **VERIFIED** (`EXECUTOR_IDENTIFICATION=1`, three stacks): a typo before the correct password in each of the three sign-ins, and five wrong passwords from a fresh address (four native, the fifth denied by Django); responses, events, reputation and session plans equal. Strict Clippy and 62 unit tests. The full gate has NOT run on this tree; `gate/passed.json` is still `1faf739`'s, so CI refuses a release tag until it does.

### Batch 59 — the native flows under production conditions, 2026-12-10

A review of `v0.1.0` found that the native login almost never ran outside the fixtures, and could answer 503. Fixed in `1faf739` and released as `v0.1.1` with the owner's OK ("gas"); the canary's ImagePolicy follows the tag.

- **No more 503 from a login step.** `flow_executor::{admit, abandon, commit}` replace every `unavailable()`: when the throttle probe has no answer within 250 ms, a lock is busy or a write fails, the step rolls back and Django serves the request (its throttle may be debited twice). Only a commit whose outcome is unknown (connection lost) still answers 503, since that request must not run again.
- **Language.** `drf::language` is Django's `get_language_from_request` over the image's supported list. `en` and `id` are served; other languages decline. authentik has no Indonesian catalog, so for `id` only Django's and DRF's messages change: `localize` sets `Content-Language`, and answers with an error status decline (except OAuth2 views, whose texts are not translated). `rbac/permissions` declines for `id`, because it lists model names (`user` is `pengguna`).
- **Login with GeoIP data** (the stock image bundles GeoLite2, so this is every public client): the event context, its pickle in the session (floats) and the reputation row carry city and ASN.
- **Returning browsers**: the known-device cookie is verified (`is_known_device_token`), an existing CSRF cookie is rotated, and the first GET accepts any cookie but a session one.
- **Warm planner cache**: served without the planner lock when the cached plan equals the current one. `Plan::is_cached_as` compares values, because Django's pickle of the same plan has other bytes (shared objects, `_state` order; vectors in `views/testdata/`). Also used by the logout.
- **PKCE** on the native `authorize` (`S256`, `plain`, default `plain`).
- **Release guard**: `scripts/full-gate.sh` builds the candidate itself and records the hash of `rust/` and `candidate/` in `gate/passed.json`; `ci.yml` refuses a `v*` tag on other code.
- Harness: the read suite runs every case with an Indonesian `Accept-Language`; the identification suite signs in and out three times (cold; returning Indonesian browser on 8.8.8.8 with a warm cache; a forged device cookie with a plan Django cached); the executor suite freezes gunicorn for 1.5 s and requires a 200; authorize has two PKCE cases.
- **VERIFIED FULL GATE** on this tree (`gate/passed.json`, reports in `rust/target/m8-jobs/gate-reality`): reads 19,786 equal + 8 nondeterministic of 19,794 (all 8 served by Django); writes 544 equal + 5 nondeterministic of 549; 0 different. Executor, invalidation and authorize PASS with Rust required; all 21 steps of the three sign-ins and sign-outs native and equal; worker PASS over 6,628 tasks; schema guards clean. Strict Clippy on every crate of the CI list, 62 ak-api unit tests.
- Known limits: in a mixed canary a login whose steps alternate between stock and Gapura pods falls back to Django from the first foreign step, because a step only continues the exact session a Rust step wrote. The brand's `settings.locale` can translate error texts for requests without a session; not reproduced. `reputation.expiry` is taken as its default, 86,400 s.
- Owner's decision (2026-12-10, "biarkan"): left as they are for now. The public image contains `authentik/enterprise/` (its license forbids redistribution without a subscription); rotating the secrets still present in the infra repository's history.
- Next action, towards 100 % Rust (P3): the cold planner cache for `authorize` and `prompt=consent`; MFA challenges (TOTP, static, WebAuthn); login steps that continue a session Django wrote, so mixed pods stay native.

### Gapura 0.1.0 and the production canary (R7), 2026-12-10

- Owner: name the application Gapura, make it open source, tag versions, deploy. Added `LICENSE` (MIT, keeps authentik's notice), `CHANGELOG.md`, `docs/RELEASING.md`, a public README; the workflow is now `.github/workflows/ci.yml` and pushes `ghcr.io/kakushindev/gapura` (`main-<n>` on main; `X.Y.Z`, `X.Y`, `latest` and a GitHub Release on `vX.Y.Z`).
- CI run for `v0.1.0` green (checks, image, release). **`ghcr.io/kakushindev/gapura:0.1.0`** (also `0.1`, `latest`), package public and pullable anonymously; GitHub Release "Gapura 0.1.0". The renamed workflow restarted run numbers, so the main build is `gapura:main-1`.
- **Deployed with the owner's OK** ("gas deploy"): omb-ipb-si/infrastructure PR #1, merged as `a0759c8` on `master`. `secret_key` and the postgres credentials are now SOPS (age, `sops-monopoli-age`); `gapura-server-canary` (1 replica, `gapura:0.1.0`) sits in the `authentik-server` endpoints next to 2 stock replicas; ImagePolicy `gapura` resolved `0.1.0`, ImageUpdateAutomation up to date. First observation: `root_config` served by Rust on the canary, 0 errors in its log, apps.mysoc.id ready 200.
- **Incident during the rollout (~2.5 min, 09:25–09:28 UTC)**: I forced a reconcile of `apps-mysoc-authentik` right after the merge; it applied at 09:25:35, one second before the parent `flux-system` applied its new `decryption` block, so the Secrets went live with their `ENC[...]` strings. New pods crash-looped (the canary on the `port` value) and one old stock server pod restarted; the other stock pod kept serving and `/-/health/ready/` stayed 200. Fixed by suspending the Kustomization, re-applying the correct values from the pre-merge commit, then resuming: with decryption in place the values are unchanged. Lesson (in `docs/CANARY.md`): when a change adds `decryption`, reconcile the parent first and wait, never the child alone.
- **Second incident, same rollout (~09:28–09:45 UTC): logins slow, some 504s.** The rollout rescheduled every authentik pod, stock ones included, from `ctb-sin-vps01` (next to the database, `cp.kurasuta.kakushin.dev`) to the home node `home-bm-hlp01`, where each DB round trip is 20–57 ms plus ~150 ms DNS; probes timed out and `root/config` took 51 s. Not a Gapura defect. Fixed with the owner's OK in infra `a8b7d6b`: `nodeSelector` pins server and worker to `ctb-sin-vps01`, and the **Gapura canary is paused (`replicas: 0`)**, because vps01 is at 85 % memory with the 4 stock pods. Afterwards all endpoints 200, `root/config` 0.4–0.7 s, login flow 1.3–1.6 s.
- **Canary resumed the same day** (owner: replace one stock server replica): infra `d5e287c` (server HPA min 1, canary 1). The owner then disabled the server HPA (`ec62a3b`; the chart's default 1 replica) and set the worker HPA to `enabled: off`, min = max = 1 — `off` is not read as false there, so the worker HPA still exists, fixed at 1. Flux moved the canary to `gapura:0.1.1` at 15:41 UTC (`c16c44d`). Seen 2026-12-10 23:45 UTC: 1 stock server, 1 canary (0.1.1, 8 h, 0 restarts), 1 worker, all on vps01 (82 % memory). Over 8 h the canary answered 6,331 requests with 0 5xx (stock: 6,716, 0 5xx); Rust served users, notifications, JWKS, events, groups, applications and one executor step; top declines `executor wrapped query keys` (12), `session user` (5), `scope mapping not reproduced` (5).
- Next: watch the canary's served/declined counters and 5xx for a few days; the rollback drill is implicit (sessions alternate between stock and Gapura pods on every request); then promotion (`server.image` in `release.yaml`). Follow-ups: bump GitHub Actions to Node 24 majors; the plaintext secrets remain in the infra repo's git history (rotation is a separate owner decision).

### Merge gate — P3 Batch 58 + P5 on `main` (`3934794`), 2026-12-08

- Merged `claude/p3-oauth2-authorize-73bfa8` (`3a61e0b`) and `claude/p5-worker-actors-8ddc29` (`3934794`); the only conflict was `tests/api/run.sh` (both suites kept, worker last). Strict Clippy and unit tests (ak-api 58, ak-pickle 8 + 8, ak-events 1) pass in the toolchain container.
- **VERIFIED on the merged candidate**: reads 18,323 equal + 16 nondeterministic of 18,339, 0 different; writes 544 equal + 5 nondeterministic of 549, 0 different (494 served by Rust); invalidation and authorize PASS (`merge-gate`); executor `EXECUTOR_REQUIRE_RUST=1` PASS (`merge-exec`, 81 s); `EXECUTOR_IDENTIFICATION=1` PASS (`merge-gate-ident`); worker `WORKER_REQUIRE_RUST=1` PASS, ref = ref2 = cand over 6,628 tasks (`merge-worker`, 1,224 s); schema guards clean.
- **Harness lesson**: in one combined run the executor suite failed ("executor did not populate the planner cache", 937 s) and the worker suite never settled (1,128 queued ported tasks instead of 403), because reads and writes had already spent the anonymous throttle and filled the event backlog. `tests/api/run.sh` now refuses executor or worker together with reads/writes, and worker with anything; `scripts/full-gate.sh` runs the four groups (api, flows, identification, worker) on fresh stacks under the Docker lock.
- The reference PostgreSQL (`reference-postgresql-1`) was found stopped twice (clean shutdown, cause unknown); `scripts/full-gate.sh` and `scripts/bench-hybrid.sh` start it.

### Canary benchmark and the pickle-cycle leak (`77ba958`), 2026-12-08

- **Leak found by the benchmark, not by any differential**: the release hybrid server grew from 108 MiB to 6.7 GiB after 8,206 `GET /api/v3/core/applications/` (`rust/target/bench/mem-3`). Django's `app_access` cache pickles models whose `fields_cache` points back at the owner; `ak_pickle` read them into `Rc` graphs that never freed. `ak_pickle::loads` now returns a `Pickle` guard (Deref to `Value`) whose drop runs CPython-style trial deletion over the memo and empties only containers no outside reference reaches (2 unit tests with CPython vectors: a self-referencing list is freed; a value cloned out keeps its subgraph).
- **After the fix** (`rust/target/bench/canary-3`, one stack loaded at a time, k6 16 VUs × 20 s per endpoint, Django with the default 2 gunicorn workers): hybrid peak 736 MiB vs Django 740 MiB (the last step on both is Django warming up on `admin_version`).

  | endpoint | Django p50 / p95 ms | hybrid p50 / p95 ms | Django req/s | hybrid req/s |
  | --- | --- | --- | --- | --- |
  | oauth2_discovery | 2,525 / 3,467 | 10.6 / 14.4 | 1 | 214 |
  | root_config | 140 / 214 | 7.8 / 13.7 | 16 | 269 |
  | brands_current | 157 / 242 | 9.5 / 13.2 | 14 | 236 |
  | users_me | 218 / 280 | 15.5 / 19.5 | 11 | 146 |
  | applications_list | 996 / 1,544 | 20.4 / 26.1 | 2 | 112 |
  | admin_version (Django on both) | 841 / 1,106 | 960 / 1,468 | 3 | 2 |

  `admin_version` is forwarded on the hybrid; across three runs its p50 was within ±15 % either way (999/984, 841/960), so the forward adds no measurable cost at this resolution.
- **Full gate PASSED on the fix** (`scripts/full-gate.sh rust/target/m8-jobs/gate-pickle`): api (reads 18,331 equal + 8 nondeterministic, writes 545 + 4, 0 different), flows (executor, invalidation, authorize with `*_REQUIRE_RUST=1`), identification, worker (ref = ref2 = cand, require-rust PASS).

### R6 hybrid canary (decided 2026-12-08), `28f9751`

- Owner: "kita dahulukan canary dulu hybrid buat ngejer production". Recorded in `docs/MIGRATION_PLAN.md` (R6) and runbook `docs/CANARY.md`.
- Done: `AUTHENTIK_RS_API=off` / `AUTHENTIK_RS_API_DISABLE` (path prefixes) in `rust/src/server/core.rs` (3 unit tests); counters `authentik_rs_api_served_total{route}` and `authentik_rs_api_declined_total{reason}` (metrics differential lists `authentik_rs_*` as hybrid-only); `.github/workflows/hybrid-image.yml` (fmt, Clippy, unit tests, push `ghcr.io/kakushindev/auth-rust:main-<n>`; not pushed, so never run); `scripts/bench-hybrid.sh` + `tests/bench/hybrid.js` (k6, stock vs release hybrid).
- **CI live** (pushed with the owner's OK, 2026-12-10): run 1 failed on a stale `registry_matches_ak_api` assertion (`users/me`, `brands/current` are native since P1) and the DB-bound outpost session test; fixed in `912728e`. Run 2 (`48496726742`) green: fmt, Clippy, unit tests 16 min, image 10 min. **`ghcr.io/kakushindev/auth-rust:main-2`** (amd64, digest `sha256:b22d309d…`, package public) is the first hybrid canary image. The actions warn that Node 20 is deprecated: bump checkout/cache/buildx/login/build-push to their Node 24 majors.
- Next: the deploy change in `omb-ipb-si/infrastructure` `apps/mysoc/authentik/` (owner's OK; move `secret_key` to SOPS first), staging or one replica, rollback drill.

### Batch 58 — P3 / M11 native silent `OAuth2` `authorize`

- **`GET /application/o/authorize/`** (`views/oauth2_authorize.rs`, route `oauth2_authorize`, wired in `handles()`/`serve()` next to `flow_invalidation`): `AuthorizationFlowInitView` for a logged-in session, `response_type=code`, query mode, served only when the `planner/<flow>#<user>` cache is warm with a plan for the authorization flow that has no bindings or markers (so the planner writes nothing and the fulfillment stage is the only, silent stage). Own input checks instead of `drf::admit` (`drf::admit_page`: invalid CSRF cookie, language other than `en`). Accepted parameters: `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, each at most once. One REPEATABLE READ transaction: `LOCK` of the flow, binding, policy, application, provider and scope-mapping tables `IN SHARE MODE NOWAIT`, the session row `FOR UPDATE NOWAIT` (then `ak_auth::session::resolve` on the locked row: the user, no `last_ip` change, `save_if_modified`), the provider (exactly one for the client id, with an application), strict redirect URIs only, `check_scope` (none asks for every configured scope; others are cut to the configured ones; sorted, since Python's set order is per process), `policy::static_passing` on the application, the flow (`authorization`, authentication `none`/`require_authenticated`, no enabled flow binding), the cached plan, and `InitialPermissionsMiddleware` (decline when a role's initial permissions cover the code, event or task). Writes: the `AUTHORIZE_APPLICATION` event through `ak_events::event::new_from_http` (`authorized_application` as `model_to_dict`, `flow`, `scopes`), the `AuthorizationCode` (`auth_time` = the session's pickled `login_event.created`, `expires` = now + `access_code_validity`, nonce as given, no PKCE, `session_id` = the session key), the session saved as `SessionStore.save` does with the two history plans appended by `ak_pickle::write::edit` (`Edit::Append`), and the 302: `urlunsplit` of the redirect URI with `urlencode(parse_qs(query) | {code, state}, doseq=True)`, Django's view headers (`text/html; charset=utf-8`, `Content-Language: en`, `Vary: Accept-Language, Cookie`, `X-Frame-Options: DENY`) and the refreshed session cookie (no `Max-Age` for the fixture's `_session_expiry = 0`).
- Declines: a cold planner cache or one with bindings, `prompt`, `max_age`, PKCE, `response_mode`, `request`, `ui_locales`, `login_hint`, the policy buffer's parameters, other response types, a regex redirect URI or one whose parts `iri_to_uri`/`parse_qs` would change (percent-escapes, fragment, upper-case scheme), GitHub-compatibility scopes, scopes outside printable ASCII, flow or dynamic application policies, a session holding `plan` or `get`, without a history list or login event, impersonation, a moved `last_ip`, an `Authorization` or outpost header.
- **Characterized** on the reference (`rust/target/m8-jobs/authorize-char/char.json`, all three stacks Django): the redirect headers above, the cookie claims (`acr`, `authenticated`, `iss`, `sid`, `sub`), and that the cold request caches the plan with the params, application and consent context while the warm one leaves the cache untouched.
- **Harness**: `tests/executor/authorize.py`, `differential.py --authorize[-require-rust]`, `API_SUITES=authorize` with `AUTHORIZE_REQUIRE_RUST=1` in `tests/api/run.sh`. Three authorizes per stack with the fixture `session-super` cookie and the session's stored `last_ip`: a cold cache (Django on every stack), then two warm ones (Rust required on the candidate): every scope by default with a nonce and no state, and an unconfigured scope cut with a quoted state. Compared: the response (code masked after matching the new row), header set and cookie attributes and claims, the code row (scopes sorted, TTL against the event), the event (no request id, which must equal `X-authentik-Id`; scopes sorted; brand without pk), the two new history plans normalized in the reference image (random UUIDs masked; stage class, lazy name type, view, marker classes, context), the rest of the session, and the planner cache (digest unchanged by warm requests).
- **VERIFIED** (`rust/target/m8-jobs/authorize-1`, candidate binary sha256 `3ba1eaebcf837767…` built from this tree): `AUTHORIZE_REQUIRE_RUST=1` PASS; refs equal to each other and to the candidate in all three cases, both warm cases on `oauth2_authorize`, the cold one declined (`cold authorization planner cache`). Seeded differences: 11/11 session-history perturbations of the candidate's own Rust-written session and 9/9 request-result perturbations detected. Three schema guards pass. Django continues the Rust-written session (a following `prompt=consent` authorize, declined by Rust, was answered by Django as the logged-in superuser). Strict Clippy (`-D warnings`) on ak-api, ak-events, ak-pickle and the server package; 58 ak-api unit tests (new: redirect URI, scope and login-event date) and 8 + 1 ak-pickle tests pass in the toolchain container.
- **Pre-existing**, not from this batch: the server test `server::compat::tests::registry_matches_ak_api` fails on `!handles("GET", "/api/v3/core/users/me/")`, stale since P1 ported `users/me`.
- Next action: widen the slice: the cold planner cache (publish the plan with the params, application and provider pickles as Django caches it), `prompt=consent` with the in-memory consent stage, PKCE (`code_challenge`/`method`) and `response_mode=fragment`; then the full read/write gate on the combined tree.

### P5 / M13 — native worker for the hot actors (branch `claude/p5-worker-actors-8ddc29`)

- **`authentik native-worker`** (`rust/src/native_worker.rs`, crate `rust/crates/ak-worker`) is a Rust consumer of the Postgres task broker. It runs next to the Python worker (`ak worker`), in its own container: it binds the worker metrics and health ports.
  - It claims only the ported actors, and only for the public tenant. Claim, lock and ack follow `django_dramatiq_postgres`: the `UPDATE … pg_try_advisory_lock` claim on a dedicated locks connection, `pglock` lock ids, and the `done` ack with `message = b""`, `eta = NULL`, `result = pickle(None)`, result expiry +10 min.
  - Each message runs in one transaction that also writes the middleware's task logs ("Task is being processed", the actor's own logs, "Task finished processing without errors").
  - **Decline principle:** a message an actor cannot reproduce exactly is rolled back. While the lock is still held it is set back to `queued`, the id is notified again for the Python worker, and Rust ignores it for 10 minutes.
  - `AUTHENTIK_RS_WORKER_ACTORS` restricts the worker to some of the ported actors.
- **Ported actors:**
  - `event_trigger_dispatch`.
  - `event_trigger_handler`: the policy engine with mode `any` and no cache read. Event-matcher policies only, with `negate` and static user/group bindings; each `PolicyResult` is written to the policy cache like `PolicyProcess`.
  - `notification_transport`: local delivery only.
  - `notification_cleanup`.
  - `outpost_session_end`: channel-layer `group_send` (msgpack + zlib).
  - The SCIM `scim_sync_{direct,m2m,delete}_dispatch` actors (`enqueue_with` gained `rel_obj` and `uid`).
- **Declined by design** (Python runs them):
  - Policies other than event matchers, or with execution logging.
  - Email and webhook transports, and local transports with a body mapping.
  - Notifications for a user with an open websocket: the Python message carries `NotificationSerializer` data.
  - An event `user.pk` that is not an int.
  - `str(context)` follows CPython: floats are formatted like `float.__repr__`, and printability comes from a table generated from the image's CPython 3.14.5 (Unicode 16, `ak-worker/src/printable.rs`).
- **Not ported:**
  - `outpost_send_update`: it rebuilds outpost tokens and permissions.
  - The Enterprise providers' dispatchers: Enterprise is excluded.
  - All other actors.
- **Harness:** `API_SUITES=worker` in `tests/api/run.sh` (needs `CAND_BINARY`; `WORKER_REQUIRE_RUST=1`) runs `tests/worker/differential.py`. The three server-only stacks get worker services from `tests/worker/compose.yml`, and the run goes in four phases:
  1. `prepare.py` removes the brands API's 500s (fixture brands with ints above 64 bits). `capture.sql` keeps every task message and logs every policy-cache and channel-layer write. `scenario.py` then queues the same work on every stack: 8 fixed-UUID events, P5 rules, transports, users and group, a backchannel SCIM provider, deletions with mappings, explicit m2m/delete dispatches, a schedule-sent cleanup, outpost session end, and seeded websocket channels.
  2. `cand-native` runs alone until every ported task is done or declined.
  3. The three Python workers run, plus `cand-native`, until no ported task is runnable.
  4. `probe.py` compares, per stack:
     - Ported tasks: state, retries, result, logs and arguments. Random UUIDs are mapped to natural names.
     - SCIM syncs and network transports: by what was enqueued only.
     - Notifications, policy-cache writes (unpickled), channel messages (decompressed) and new events.
- **VERIFIED** (`rust/target/p5-run3`, debug binary):
  - `WORKER_REQUIRE_RUST=1` PASS. ref vs ref2 equal, ref vs cand equal.
  - Compared: 6,628 tasks, 1,747 notifications, 3,729 policy-cache writes, 689 channel messages, new events by action.
  - Rust processed 5,315 messages natively and declined 758 for the designed reasons only.
  - Schema guards pass on all three databases. Strict Clippy (authentik, ak-worker, ak-events) and unit tests pass.
- **Throughput:** the debug build processes about 6 tasks/s on one core. The fixture's backlog (~400 queued ported tasks, ~7k with their children) makes the suite take about 19 minutes. A release build should be measured before production use.
- **Next actions:**
  - Seeded-difference self-test for the worker probe.
  - `outpost_send_update` (permission rebuild via `build_user_permissions`).
  - Local notifications for connected users: needs `NotificationSerializer` data in Rust.
  - Schedules: the scheduler stays on Python.

### Batch 57 — P3 / M9 native `user_login` and default invalidation flow

- Environment moved to the owner's macOS arm64 host (Docker 8 CPU / 7.7 GiB). Host `cargo` lacks `cmake`, so builds, Clippy and unit tests run in `authentik-rs-toolchain:2026.2.7` (`docker build --target rust-toolchain -t authentik-rs-toolchain:2026.2.7 -f candidate/Dockerfile rust`, then `scripts/rust-check.sh`). The fast candidate is the pinned image retagged `authentik-rs-candidate:2026.2.7` with `CAND_BINARY=rust/.cand/authentik` mounted. The reference stack (`reference/compose.yml`) was bootstrapped fresh; only its PostgreSQL must run for `tests/api/run.sh`. The host-built `rust/target/debug/ak-schema-guard` is passed as `API_SCHEMA_GUARD`.
- **`user_login` GET** (`views/flow_login.rs::login_get`, written in `7adbe87`): `do_login` with `is_known_device`, `login()` with `cycle_key`, the `user_logged_in` receivers (`last_login`, LOGIN event stored as `login_event`, `AuthenticatedSession`, reputation +1), `set_session_duration(0)` and the bindings, then `_flow_done`'s final redirect, the known-device cookie, CSRF rotation and the new session cookie. Declines a stage with a duration, remember-me offset or `terminate_other_sessions`, a request with a known-device or CSRF cookie, and GeoIP data for the client.
- **Default invalidation flow** (`views/flow_logout.rs`, route `flow_invalidation`): GET of `default-invalidation-flow` for an active, non-impersonated session without a stored plan. Plans the single `UserLogoutStage` binding (`flow_plan::build_expecting`), publishes the cold `planner/<flow>#<user>` cache entry, logs out through `ak_events::logout::flow_logout` (LOGOUT event with brand and request id, cascade checks that also cover every `flow_pre_user_logout` receiver, flush, `outpost_session_end`), answers the `root-redirect` final redirect and deletes the cookie. Declines a warm planner cache, flow policies, other stages, binding policies, and every cascade receiver `ak_events::logout` declines.
- **VERIFIED** (`rust/target/m8-jobs/login-logout-1`, `logout-1`): `EXECUTOR_IDENTIFICATION=1` — all six login steps on the Rust route, equal to both references in responses, cookies and normalized state (session values, history, LOGIN event, reputation, `users/me` with the new session). `EXECUTOR_REQUIRE_RUST=1` executor suite PASS (10 seeded differences). `INVALIDATION_REQUIRE_RUST=1` PASS on `flow_invalidation`. Schema guards pass. Strict Clippy (ak-api, ak-events, server) and 54 + 7 + 1 unit tests pass in the toolchain container.
- **Full gate PASSED on `022fb6c`** (re-run on an idle host with `API_JOBS=6`): reads `gate-57c` 18,332 equal + 7 nondeterministic of 18,339, 0 different; writes `gate-57d` 546 equal + 3 nondeterministic of 549, 0 different, 494 served by Rust, 5 seeded differences detected; schema guards clean. Run 1 (`gate-57`) was void: a 60 s HTTP timeout under host overload, and the macOS host's Homebrew Python could not import `cryptography` for the OAuth token invariants (fixed with `brew install cryptography` and `brew link --overwrite cffi`; the harness runs `python3 -I`). Docker turns between sessions use the atomic lock `mkdir ~/.cache/ak-docker-lock` (release with `rm -rf`); never wait on `pgrep -f tests/api/run.sh`, which matches the waiter's own command line.
- **`ak_pickle::write::edit`** (unit test + CPython check with cycles, shared objects and 100 kB frames): applies `Append`/`Set` to the top-level dict of a stored pickle by keeping the original opcodes (minus `FRAME` headers and `STOP`) and appending opcodes with memo indices after the original's. This is how Rust changes a Django-written session without re-pickling it (cyclic `fields_cache`s cannot be re-pickled from a tree). Keys cannot be deleted this way: decline when Django would delete one.
- `tests/api/populate.py` adds the `p3-implicit` OAuth2 provider/application (confidential, implicit-consent flow, strict redirect `https://p3-implicit.example.test/cb?x=1`, openid/email/profile mappings). Fixture key changes: the next run rebuilds it.
- **Characterized** (Django shell in the reference image) the silent `authorize` path, implicit-consent flow, `response_type=code`, query mode, logged-in session:
  - `PolicyAccessView`: params checks, provider → application (`provider_id` unique), `user_has_access` without cache (`policy::static_passing`), `get_login_event` (session `login_event`), scope descriptions (`ScopeMapping` of the provider with `scope_name` in the scopes, `ORDER BY scope_name`, `{"id", "name": description}`), `FlowPlanner.plan` (flow `authentication` none/require_authenticated, no flow policy; the `planner/<flow>#<user>` cache is **set with the context**, including the `OAuthAuthorizationParams` dataclass and the `Application`/`OAuth2Provider` model pickles, so the first slice should serve only a warm cache whose `FlowPlan` has no bindings or markers).
  - `to_redirect` with `allowed_silent_types=[OAuthFulfillmentStage]`: session `plan` set, the stage pops `params`/`application` from the context, AUTHORIZE_APPLICATION event (`app` `authentik.providers.oauth2.views.authorize`, kwargs `authorized_application` = `model_to_dict` `{app: authentik_core, model_name: application, pk: hex, name}`, `flow` = flow pk hex, `scopes` = `" ".join(set)` — order is per-process random, normalize by sorting), `AuthorizationCode` (`_scope` joined the same way, `auth_time` = login event `created`, `expires` = now + `access_code_validity`, nonce/challenge NULL when absent, method defaults to `plain` only with a challenge, `session_id` = session key), `302` to `urlunsplit(redirect_uri with urlencode(parse_qs(query) + code + state, doseq))`, state `""` when absent.
  - `stage_ok()` runs **twice** (inside `redirect()` and again in `to_redirect`): the session's history list gets two `deepcopy`'d plans, then `cancel()` deletes `plan` (and `get`). Entry 1: `FlowPlan(flow_pk, [in-memory binding], {is_sso: True, consent_header: "You're about to sign into <app name>.", consent_permissions: [...]}, [StageMarker()])`; entry 2: same context, no bindings or markers. Decline when the session has no history list, or holds `plan`/`get` (their deletion cannot be expressed by `edit`).
  - In-memory binding pickle (`rust/target/m8-jobs/inmem.out`, from `inmem.py`): `FlowStageBinding` state `_state` = `ModelState` **without `adding`**, `{db: "default", fields_cache: {"stage": <Stage>}}`; fields `pbm_uuid` (random), `policy_engine_mode` = `PolicyEngineMode("any")` (enum REDUCE, not a str), `policybindingmodel_ptr_id` None, `fsb_uuid` (random), `target_id` None, `stage_id` (the stage's UUID object), `evaluate_on_plan` False, `re_evaluate_policies` True, `invalid_response_action` = `InvalidResponseAction("retry")` (enum REDUCE), `order` None, `_django_version` `5.2.17`. `Stage` state: `ModelState {db: "default", fields_cache: {}}`, `stage_uuid` (random), `name` = `django.utils.functional._lazy_proxy_unpickle(gettext, ("Dynamic In-memory stage: Final stage, restores params from Flow.",), {}, builtins.str)`, `__in_memory_type` = global `authentik.providers.oauth2.views.authorize.OAuthFulfillmentStage`, `_django_version`.
- Next action: implement `views/oauth2_authorize.rs` from the characterization above (route on `/application/o/authorize/` in `serve()` like `flow_logout`, its own CSRF-cookie and English checks instead of `drf::admit`, which demands JSON), a harness `tests/executor/authorize.py` (two authorizes per stack with the fixture `session-super` cookie and the session's stored `last_ip` as `X-Forwarded-For`; the first warms the cache through Django, the second must be Rust; compare the response with the code masked, the code row, the event with sorted scopes and no request id, and the two new history entries normalized with random UUIDs masked), then characterize Django's exact redirect headers against it.

### Batch 56 — P3 / M9 native password and authenticator-validation skip

- Rust now serves the default authentication flow through the password stage and the validation skip. Every step requires the session to hold exactly the state the previous Rust step wrote; anything else declines, and Django can continue any of these sessions. Steps: password `GET` (`views/flow_password.rs`), password `POST`, and the authenticator-validation `GET` for a user without devices (`views/flow_login.rs`).
  - Each `GET` and `POST` runs the binding's `ReevaluateMarker`: the blueprint's managed expression policies, recognized by SHA-256, with each `PolicyResult` stored like `PolicyProcess` (`raw_result=True`).
  - The password `GET` stores the reputation total as the initial score and resolves the avatar through `avatar::resolve`. It declines when a recovery flow is configured.
  - The password `POST` requires `InbuiltBackend` first and an exact username. It declines a wrong password or an outdated hash before writing, so Django records the failure. It adds `auth_method`, `auth_method_args` and `user_backend` to the context, replaces `pending_user` with a `backend`-annotated user, appends the history entry and pops the binding.
  - The validation step needs `not_configured_action = skip`, a zero `last_auth_threshold` and no row in any device table. It stores an empty device-challenge list and calls `stage_ok`.
- `tests/api/run.sh` gains `EXECUTOR_IDENTIFICATION=1`, which runs the login-sequence check with Rust required.
- **VERIFIED.**
  - Executor login sequence: all five steps (identification GET/POST, password GET/POST, validation GET) on the Rust route and equal to both Django references in responses and normalized session state, including the initial score.
  - Default executor suite with `EXECUTOR_REQUIRE_RUST=1`: PASS with 10 seeded differences detected.
  - Unit tests: 54 ak-api and 7 + 1 ak-pickle pass; strict Clippy on ak-api and the server passes.
  - Full gate on the preceding Codex identification-POST binary `c0898e042e5b7bec`, which uses the same source except these modules: reads 18,332 equal + 7 Django variations of 18,339, writes 544 + 5, executor PASS, schema guards pass.
- Next action: the `user_login` GET. `login()` with `cycle_key`, `_auth_user_*` and CSRF rotation; the `user_logged_in` receivers (`last_login`, LOGIN event with method and args stored as `login_event`, `AuthenticatedSession`, reputation +1); `set_session_duration` and `set_session_ip`; then `_flow_done`'s final redirect challenge.

### P3 / M9 — native identification

- **VERIFIED** first GET on candidate `801262d407ec82b3`. [Production-first plan](docs/MIGRATION_PLAN.md#production-first-order-decided-2026-11-30), blob `5f34bd0`. The cold anonymous GET served Rust and produced Django-compatible session and planner state. Django resumed that session. Two simultaneous cold GETs resulted in one Rust response, one Django response and two distinct, equivalent sessions. The low-rate fixture verified the Django error challenge and state after throttle exhaustion. Build, 60 unit tests, strict Clippy, three schema guards, session/logout checks, 2,942 equal reads with three Django variations, and 149 equal writes with one Django variation passed. The job's aggregate failure came from the outdated POST fixture's marker assertion, which is covered by the separate corrected candidate below.
- The preceding snapshot `5517272710271d32` passed the full API differential with 18,333 equal reads plus six Django variations and 544 equal writes plus five Django variations. The concurrent-flow lock correction followed that snapshot.
- **VERIFIED** ordinary POST characterization `identification-9b6a1b730345b41c` using the `801262d407ec82b3` binary. Django accepted the Rust session on successful POST, preserved its anonymous identity and history, and continued to the password challenge. `pending-user-56fca4bc7884ff17` independently verified Django can read the Rust representation of all 16 pending-user fields, including UTC timestamps and both last-login states.
- **IMPLEMENTED_UNVERIFIED** bounded native identification POST in the live tree. RED `identification-native-red-e797bfb104073e9c` produced equivalent POST and password responses but failed the missing native POST route. Retest the strict route and Django password continuation, then run the affected integration checks. Evidence is under `rust/target/m8-jobs/`.

### Batch 55 — P3 / M9 executor semantic oracle and model metadata

- **VERIFIED** candidate `32b497bab256c47f` (base `ad0c737`; [production-first plan](docs/MIGRATION_PLAN.md#production-first-order-decided-2026-11-30), blob `5f34bd0`). All three cases matched both Django references: initial identification challenge and cookie, direct continuation of the untouched session, and continuation that preserves a context marker absent from the planner cache. The state comparator verified the same four stage bindings in session and planner cache. The oracle detected ten seeded differences and all three schema guards passed. All requests exercised Django fallback. Evidence is in `rust/target/m8-jobs/executor-32b497bab256c47f/`.
- Candidate `20187a855fae99b3` built from the December 7 runtime and passed the initial two-case executor differential, schema guards, ten seeded normalizer checks and pinned metadata regeneration. The final snapshot reuses that binary. Review added a continuation before the oracle rewrites the test session and validates non-object challenge responses before accessing fields.
- The new oracle compares Django model concrete fields, resolved stage classes, marker classes and binding references, and context without including lazy model caches. Seeded perturbations cover session history and ordered query data as well. The existing metadata generator records the model classes and field ordering for the pinned blueprint's bindings and stages.
- Next P3 / M9 action: implement the anonymous first executor GET from Batch 54. Use the metadata in `rust/crates/ak-api/src/views/flow_pickle_metadata.json` for model pickles, support `QueryDict` dictionary items in the Rust writer, and run the three-stack executor fixture with `EXECUTOR_REQUIRE_RUST=1` to require Rust on the first GET and Django continuation of its session.

### Batch 54 — P3 executor storage decision (characterization, no runtime change)

- **Characterized** the first anonymous `GET /api/v3/flows/executor/default-authentication-flow/?query=next%3D%252F` on the reference. Django sends the identification challenge and creates a session: a new key, an `authentik_session` JWT cookie, and a row with `last_ip` and `last_user_agent`. The pickled data holds `authentik/flows/get` (`QueryDict`), `authentik/flows/history` (`[]`) and `authentik/flows/plan`, 2,913 bytes in total. The planner also writes `goauthentik.io/flows/planner/<flow_pk>#None`, 2,008 bytes; another stored plan is 1,020 bytes.
- **Finding:** the session's `FlowPlan` pickle is not a pure function of the plan. `FlowStageBinding.stage` (an `InheritanceForeignKey`) and every relation a stage view reads (`password_stage`, `captcha_stage`, `enrollment_flow`, `sources`, ...) populate `_state.fields_cache` during the request, and that cache is pickled with the cyclic `stage_ptr` → subclass references. Byte-for-byte equality would mean reproducing each Django attribute access in each stage view.
- **Decision (P3):** session and flow-cache pickles written by Rust must be *semantically* equal to Django's, not byte-equal. When unpickled by the reference image they must give the same `FlowPlan` with the same `flow_pk`, binding PKs, stage classes and field values, marker classes and their binding PKs, and the same context, ignoring `_state.fields_cache` and memo identity. Django must also continue the flow from a Rust-written session, and the reverse must hold. Rust then stays free to omit lazily loaded caches. The harness needs a session/cache normalizer that unpickles in the reference image. Model-pickle field order comes from Django metadata (`concrete_fields` attnames), captured by a generator like `/home/coder/.cache/ak-scripts/stage_meta.py` and checked into the repo.
- **Next action:**
  1. Add that normalizer to `tests/writes/write_diff.py` (or a new executor harness) and prove it detects seeded plan differences.
  2. Generate the stage/binding/flow pickle metadata.
  3. Implement the first slice: an anonymous first `GET` of the default authentication flow (planner without flow policies, `StageMarker`/`ReevaluateMarker`, session creation and cookie, the planner cache write, the identification challenge without sources or passkeys). Everything else declines.

### Batch 53 (Codex) — status

Resume on `main` at `afd2991` with the Batch 50 runtime already in Git. The [production-first order](docs/MIGRATION_PLAN.md#production-first-order-decided-2026-11-30) (blob `5f34bd0`) supersedes the next actions in the historical entries below.

### Batch 53 — P2 regression gate before P3 interactive executor

- **VERIFIED** candidate `1c34840a50c554a8`, base `afd2991`. Full `tests/api/run.sh` with 12 API jobs and both read and write selectors empty, using the verified local binary from `beb4f0a06f62a2b2`. Reads matched 18,336 of 18,339 cases with three reference variations in `flows_instances`. Writes matched 544 of 549 with five reference variations. Session/logout state, the seeded write-difference self-test, and all three schema guards passed. The supervisor recorded exit 0 and all 457 frozen inputs matched. The only later live delta from this P2 snapshot is the P3 test module and its fixtures. Evidence is in `rust/target/m8-jobs/1c34840a50c554a8/`.
- **VERIFIED** P3 / M9 storage characterization `flow-plan-wire-59a3991c60de`. Django protocol-5 fixtures cover an empty `FlowPlan` and one stored binding paired with a plain `StageMarker`. The first wire test exposed `ModelState` field order for a foreign-key binding loaded with `from_db()`. The corrected fixture assembly puts `fields_cache` first. The existing Rust writer reproduced both Django pickles byte for byte, the Rust reader decoded both, and Django successfully unpickled the regenerated fixtures. All six `ak-pickle` unit tests and strict Clippy passed. Changes are confined to `#[cfg(test)]` Rust code and fixture files. See `upstream/authentik/flows/planner.py`, `upstream/authentik/flows/tests/test_executor.py` and `rust/crates/ak-pickle/testdata/gen_flow_plan_vectors.py`.
- Next P3 / M9 action: read the active session plan from the executor path for a bounded ordinary-stage subset. Compare `flow_pk` with the requested flow and validate binding/marker alignment. Characterize same-flow resume, cross-flow cancellation and reevaluation fallback against `upstream/authentik/flows/views/executor.py` and `upstream/authentik/flows/tests/test_executor.py` before taking over any session writes.

### Batch 52 — P3 / M11 source-backed JWT client assertions

- **VERIFIED** final candidate `beb4f0a06f62a2b2`. Rust supports one configured OAuthSource, one matching public RS256 JWK, and the default source user-path template. The implementation preserves source precedence, anonymous static authorization before account creation, initial expiry persistence, and source attribution in LOGIN. Unsupported source configurations continue through Django.
- Red candidate `40a0afc505edd571` reused verified runtime `c48fe31bb95ae2d6`. All three source cases matched Django response and database state. Each failed on missing Rust route coverage. Unit RED `fe393e8225fa4cf5` failed on the missing source-JWK verifier.
- Runtime candidate `79fdf23a62e82cb4` built and passed 53 unit tests. Strict Clippy found two formatting and assertion-style diagnostics. The combined candidate fixes them and includes the final precedence fixture, which makes one signed assertion eligible through both source and provider.
- `7fa2b9f9cc9ecb6d` passed build, 53 unit tests, strict Clippy, 1,407 equal reads plus three Django variations, 45 equal writes, session/logout state and the schema guards. Review tightened the source gate so it bypasses stored-provider row locks, and extended JWK selection to a unique matching `kid` in a rotating set. It accepts RS256 from the header when that JWK omits `alg`. The reviewer confirmed both corrections.
- The final gate passed build, 53 API unit tests, strict Clippy, session/logout state and all three schema guards. It recorded 1,404 equal reads and six Django `check_access` diagnostic variations out of 1,410, and all 45 writes equal. The three new cases prove source precedence during account creation, reuse without a stored assertion token, and policy denial without user-ID allocation. All 457 frozen inputs match the manifest. The live tree differs only in the compatibility report among captured inputs. Evidence is in `rust/target/m8-jobs/beb4f0a06f62a2b2/`.
- Next action: run the full P2 regression gate before migrating the P3 interactive executor. Start that slice with the `FlowPlan` session/cache contract in `upstream/authentik/flows/planner.py` and the executor tests in `upstream/authentik/flows/tests/test_executor.py`.

### Batch 51 — P3 / M11 provider-backed JWT client assertions

- **VERIFIED** combined candidate `c48fe31bb95ae2d6`. Rust handles JWT assertions using an exact stored access token from an explicitly trusted OAuth2 provider. It verifies the RS256 or ES256 signature and time claims, applies the recipient app's static bindings, and reuses native LOGIN, dispatch and issuance. Source-backed federation and unsupported keys, payloads or request/token states continue through Django.
- Red snapshot `bf06d091cb4750ce` used the verified Batch 50 runtime. The six initial provider-federation cases matched Django's responses and state and failed the required Rust routes. It covered RSA and EC, explicit assertions and form-secret fallback, expiration, future validity, static denial and an untrusted provider. The final gate also checks malformed or missing assertion inputs and the mixed source/provider fallback.
- `6f9f744368683a27` passed the broad differential (1,407 equal reads, three reference variations, 41 equal writes) and failed strict Clippy. Follow-up `fc5af4dd381e16ed` fixed lint and sampled expiry after signature validation. It passed Clippy, 51 unit tests, 25 token reads and 41 writes. Its narrow read selector omitted the logout probes, so the logout-state gate failed. Review also found Unicode claim names can change audit redaction. The final candidate delegates those claims and verifies the redacted LOGIN event on Django.
- The final snapshot passed build, 52 API unit tests, strict Clippy, session and logout state, and all three schema guards. The differential recorded 1,404 equal reads and six Django `check_access` diagnostic variations out of 1,410, and all 42 writes equal. All 456 frozen inputs still match the manifest. The live tree differs only in the compatibility report among captured inputs. Logs and machine-readable results are in `rust/target/m8-jobs/c48fe31bb95ae2d6/`.
- Next P3 / M11 slice: source-backed assertions in `upstream/authentik/providers/oauth2/views/token.py`. Compare source JWKS precedence, anonymous app policy before persistence, and `__create_user_from_jwt` (source path, generated flag and expiry on first creation). Use `upstream/authentik/core/models.py` for `Source.get_user_path()`.

### Batch 50 — P3 / M11 generated service-user OAuth grants

- **VERIFIED.** For a supported provider secret, Rust writes a generated user in two saves with the existing policy-cache and outgoing-sync receivers. Existing profile and password fields are preserved. Static policy denial commits the user effects. A success also records LOGIN and persists the access token. Unsupported credential paths, policies and user states use Django.
- Red candidate `6a18a6f24c02ebc9` reproduced five missing Rust routes. All Django effects matched for creation, reuse, existing-profile preservation, saved-before-denied, and denial without a bound app. The first implementation read provider name from the wrong table and fell back on both generated and explicit grants. The corrected join locks the provider and its OAuth row. Corrected build, unit tests and strict Clippy passed.
- `3b1cc9cf5de7db9e` matched all 3,192 reads, including the unchanged shared user API paths. Its write run stopped at the sequence probe. Final runtime `f9ce55fcf0cdb518` passed 47 API unit tests, strict Clippy, session/logout and all three schema guards. The read gate matched 1,403 of 1,408 cases with five Django reference variations. Write-only candidate `6ad9f9c16058cd39` reused the same binary with the fixed oracle and passed 100 equal plus one reference variation of 101 OAuth/user writes. All five generated native cases and both unsupported-setting fallbacks matched their database and route assertions. Custom claims and fractional validity each allocated exactly one Django user ID.
- Signing, validity and claim mappings are prepared before user allocation. User-dependent failures after allocation can still advance the PostgreSQL sequence even when the transaction rolls back. Next action: port JWT client assertions, starting with existing federated-provider grants and their signature, expiration, policy and LOGIN contract in `upstream/authentik/providers/oauth2/views/token.py`. The source-backed branch also needs the generated user and source-path contracts.

### Batch 49 — P3 / M11 explicit app-password OAuth grants

- **VERIFIED.** The explicit username/app-password path shared by `client_credentials` and `password` checks static application policies and records LOGIN with the token insert in one transaction. Service-user generation, client assertions and unsupported policies remain on Django.
- Combined candidate `79056dd5a083d13e` passed all 1,490 reads and all 531 writes (526 equal and five reference variations), 46 API unit tests, strict Clippy, session/logout state and all three schema guards. Red `3f6a08361aa2a431` found five missing Rust routes. Review tightened credential freshness, and the gate covers owner/intent/inactive rejection and Django cleanup of expired rows.
- Follow-up `7a6ee18708d44cd0` pins the mixed fixture's live UUID before the expired UUID and uses the same binary. It passed all 1,098 `oauth2_token`/`core_tokens` reads, all 44 OAuth/token writes and three schema guards. Both cleanup cases matched on the Django route. The only input difference from the combined gate is the fixture UUID ordering.
- Next action: port the generated service-user path in `upstream/authentik/providers/oauth2/views/token.py` against its `update_or_create`, cache invalidation, sync signals and LOGIN event. See the existing user post-save behavior in `rust/crates/ak-api/src/views/core_users_write.rs`. JWT client assertions and interactive flows remain open.

### Batch 48 — P3 / M9 reputation policy and policy-result cache

- Implemented `ReputationPolicy` for supported bearer requests. `check_access` computes and stores Django-compatible per-binding results. Application searches can reuse live results without writing cache state. Session cookies, outpost tokens, unsupported policies and execution logging on refresh fall back to Django.
- The prior binary `d775b707d31b1ee0-r2` failed the ten required Rust routes. Snapshot `2cb1ab4660a47b2e` passed 46 Rust unit tests and the route assertions. Two explicit fixture verdicts disagreed with all three stacks because existing reputation rows also contribute to IP and global sums. The combined gate uses controlled forwarded IPs and requires Django to reuse a Rust-written cache entry even when re-evaluation would deny access.
- The shared pickle decoder now detects a frame longer than the remaining input. The pre-fix regression reproduced the false acceptance. Five AK pickle unit tests passed with the fix, including the CPython compatibility vectors.
- **VERIFIED** combined candidate `6d914851d981a52b`. Build, 46 API unit tests and strict Clippy on `ak-api` and `ak-pickle` passed. Reads matched 1,481 cases with four reference variations. Writes matched 521 cases with five variations. Session state, logout state and three schema guards passed. The Batch 49 changes in the live tree follow this verified snapshot and have their own gate.

### Batch 47 — P3 / M9 application library list

- Base `4535d19`. Resumed the local application-list implementation after confirming remote `main` and `m8-writes` point to that commit. Added Django-compatible warm-cache reads for empty searches, cold-cache fallback, explicit launch URL handling, and an atomic static/dynamic policy binding read shared with `check_access`.
- **PASS** combined candidate `e46eb9b10cef5994` under `rust/target/m8-jobs/`. Build, 41 Rust unit tests, strict Clippy, session state, logout state and all three schema guards passed. Reads matched 1,452 cases with one Django diagnostic variation. Writes matched 521 cases with five reference variations. The initial snapshot `acc65e96e406107b` reproduced 52 application-list mismatches. Candidate `5f221d2cd802cf9c` matched all application-list cases and failed its overall gate on Django diagnostics and asynchronous tasks in the reference. The passing combined candidate also reloads application rows after search policy evaluation and resolves write fixture apps by exact slug.
- **VERIFIED** final candidate `c82c9d2a82280f5f` uses the same compiled binary. Its write harness carries identified IPC events and their dispatch tasks between capture windows. The targeted regression confirmed that client-originated events and tasks remain in the capture. All 526 writes passed (522 equal, four reference variations) and all three schema guards passed. All 451 captured inputs match the live tree. The follow-up changes only write test inputs and compatibility notes, so the read, build and lint evidence from `e46eb9b10cef5994` still applies.
- Next action: continue P3 non-expression policies using the `PolicyResult` cache contract (`upstream/authentik/policies/{process,types}.py`). The `client_credentials`/`password` grants and interactive flows remain open. Cache-pickle frame validation is a follow-up for the shared `ak-pickle` decoder.

### Batch 46 — P3 start: static policy engine and `check_access`

- `ak-api/src/policy.rs` implements `PolicyEngine.build().passing` for targets whose enabled bindings are all static user/group bindings. It follows `compute_static_bindings`' aggregate over `all_groups()` (ancestors), modes `all`/`any`, `negate` and `empty_result`, then `_combine_results`. A policy binding declines, because `PolicyProcess` writes a pickled `PolicyResult` with its `PolicyBinding` to the cache.
- First consumer: `GET /api/v3/core/applications/{slug}/check_access/` for authenticated non-superusers. A superuser gets captured log lines and `for_user`, so that case goes to Django, as do impersonation and anonymous requests.
- Fixtures: ten `p3-*` applications covering the parent > child > grandchild group tree, negated user/group bindings, mixed `all`/`any`, a disabled binding and a dummy policy binding.
- **VERIFIED.** 41 ak-api unit tests passed, and strict Clippy passed. `check_access` reads: 268 equal + 1 nondeterministic of 269, 158 served by Rust. The nondeterministic case is a superuser on Django. A probe confirmed varied true/false outcomes across four users. A regression over seven nearby read endpoints gave 6,611 equal + 3 nondeterministic of 6,614.

### Batch 45 — P2 gate and OIDC preflight

- `TokenView` and `UserInfoView` answer their own `OPTIONS` in Rust: `TokenResponse({})`, then `cors_allow`, which admits any origin on a preflight, echoes `Access-Control-Request-Headers` and allows `GET, POST, OPTIONS`.
- **VERIFIED FULL GATE** with binary `531a738`, at 12 jobs:
  - Reads: 17,645 equal + 3 nondeterministic of 17,648, 0 different.
  - Writes: 521 equal + 5 nondeterministic of 526. The fifth is `user delete`: creation timestamps of a user an earlier case created differ between the two Django references as well.
  - Session, logout and the three schema guards passed.
- The preflight change came after the gate. The OIDC read differential ran with it: 723/723 equal (userinfo 134 and token 14 served by Rust).
- **P2 is closed except `client_credentials`/`password`.** Those grants need the policy engine, `update_or_create` of the service user and a LOGIN event, so they move to P3 with the engine.

### Batch 44 — Native token issuance, introspection and revocation

- Rust now issues tokens itself. The shared code is in `views/oauth2_issue.rs`: HS256/RS256/ES* signing, `IDToken.new` with every `sub_mode`, managed-mapping claims, session `sid` and login-event `amr`.
  - `oauth2_code.rs` handles code exchange, including the refresh token for `offline_access`.
  - `oauth2_refresh.rs` handles rotation, `refresh_token_threshold`, `__check_scopes` and `invalid_scope`. A revoked token still goes to Django for the audit event.
  - `oauth2_introspect.rs` handles RFC 7662 introspection and RFC 7009 revocation, including `jwt_federation_providers`. Public-client revocation is declined.
- Grants are validated before the provider signer is loaded, as Django does. Every read uses the row-locked transaction's connection. A first version read through the pool while holding the lock and deadlocked under 20 concurrent requests.
- **VERIFIED.**
  - Tests and lint: 40 ak-api unit tests passed, including byte equality with PyJWT 2.11 HS256 and verification of EC `r || s`. Strict Clippy passed on ak-api and the server.
  - Write differential: all groups 522 equal + 4 nondeterministic of 526. `oauth2_codes` alone is 22/22, 20 served by Rust. It uses production-shaped fixtures: RS256 with session, MFA amr and offline_access; ES256 with UPN, Unicode and PKCE; refresh rotation, threshold and invalid_scope; rotated replay to Django audit; and revocation of access, refresh and federated tokens. Each JWT is checked against the stack's certificate.
  - Read differential for OIDC (`oauth2_discovery,oauth2_userinfo,oauth2_token,oauth2_introspect`): 719/719 equal.
  - Race of 20 concurrent requests per grant: Rust issues once per code and once per refresh token. Django issued 20 of 20 in 25 and 15 rounds. This is a deliberate deviation, see `docs/COMPATIBILITY_REPORT.md`.
  - The full read gate has not run since batch 41.

### Batch 43 — Refresh-token validation

- Rust rejects refresh tokens that are unknown for the requesting provider or already expired. Still-live tokens go to Django for rotation or revocation audit. OAuth parsing also leaves duplicate Authorization and Content-Type headers to Django.
- **VERIFIED.** Candidate `370a388866e34a1f` matched all 702 API cases and passed all 512 write cases (508 equal + four reference variations), 38 API unit tests, strict Clippy, session, logout and all three schema guards. All 444 captured inputs match the live checkout. Red baseline `6fd39be9815cec0b` failed the three expected refresh coverage checks, and `559c3900ef3297a6` failed both duplicate-header assertions. The final run verified both Django-issued successful exchanges, native PKCE, expiry, provider and replay rejections, and the strict-redirect audit fallback. Reports and manifests are in `rust/target/m8-jobs/370a388866e34a1f/`.

### Batch 42 — Authorization-code validation

- Rust accepts canonical Basic OAuth client credentials and URL-encoded form credentials. It validates codes for matching strict HTTPS redirects, including expiration, provider matching and PKCE. Redirect mismatches and unsupported forms go through Django so the existing audit behavior is preserved. Django remains the sole issuer for successful exchanges.
- Baselines `72949e94c14d0a38` and `4404a04344cb3f07` confirmed the expected missing Basic and authorization-code Rust routes. Issuance prototype `bcdac21c05e4017b` passed differential checks and was removed from the active code after review. A Rust row lock cannot coordinate with Django's unlocked read of the same code, so mixed Rust/Django issuance can consume a grant twice. The candidate image keeps its Django backend identical to the pinned reference.
- **VERIFIED.** `1707642f5d523187` passed 699 OIDC cases, 512 write cases (508 equal + four reference variations), 36 API unit tests and strict Clippy. Its authorization-code cases verify native failures, both successful Django exchanges, HS256 signatures, persisted token data, sequential replay rejection and the redirect-mismatch audit. Reports are in `rust/target/m8-jobs/`.

### Batch 41 — UserInfo POST and proxy replay

- **VERIFIED TARGETED.** Candidate `ea5e4181ac066916` restored the `brands/current` route assertion (35 unit tests passed) and matched 686 OIDC cases, including the new UserInfo form POST and preflight cases. Baseline `8c344105725db660` had the 11 expected Rust POST coverage failures. The new POST observes bearer → form → query precedence. It leaves OPTIONS, session-cookie writes, unsupported forms, revoked-token audit and custom mappings to Django.
- **VERIFIED FULL GATE.** Candidate `7304cbd50f0b9151` passed at 12 jobs and two Gunicorn workers. Reads had 17,612 equal and three reference variations of 17,615. Writes had 500 equal and four reference variations of 504. Session, logout and all three schema checks passed. The proxy logged one backend retry with zero 502s in the differential. Four server tests passed, including replay of a GET after the pooled Unix socket closes and no replay of a POST with a body. This full candidate predates the review corrections and TokenView changes below.
- **REVIEW CORRECTIONS.** Rust OIDC routes check the request's tenant before using the public-schema pool. The proxy keeps requests with a body and no `Content-Length` on Django with their body intact. Replay is restricted to bodyless safe methods. Django handlers do not necessarily deduplicate `Idempotency-Key`. Red baselines `4978b63d07da1837` and `f34f92a0275a8d81` confirm the two body/replay defects.
- **TOKEN ADMISSION.** Rust handles early errors for form-based requests. Successful grants and Basic authentication still use Django. Baseline `6576b6f84b6d68ed` confirmed exactly seven expected Rust route failures with identical HTTP responses. Candidate `b6ea7ee4a9320a4e` passed all 697 targeted OIDC cases (including 11 token cases), 36 API unit tests, strict Clippy and the User write regression (66 equal + one reference variation of 67).
- **VERIFIED.** Final combined gate `b6ea7ee4a9320a4e-r2` reused the exact tested binary at 12 concurrent jobs. All 1,707 affected API cases matched. All write groups passed (500 equal + four reference variations out of 504), as did session, logout and three schema checks. The previous snapshot `111b53cc4b42c8ef` passed six server tests and observed a standalone event-dispatch task and task-log insert only on the first Django reference in a 400 validation case. The repeat used the same write assertions. The two Rust files changed since that socket-test snapshot differ only by a documentation backtick and a private error method taking its unit enum by value. All 443 inputs match the live checkout. Job manifests and raw logs are in `rust/target/m8-jobs/`.

- **P0 / M8 closed.** Commit `daafe5d` records the full gate for the ported writes. Remaining admin CRUD, including explicit User `groups`, PUT, deactivation and DELETE, belongs to P8.
- **P1 page-load reads landed.** Commit `813a538` records 16,925 equal reads and three reference variations out of 16,929, plus the original 502 on a Django-served request. See the follow-up evidence above and [proxy compatibility](docs/COMPATIBILITY_REPORT.md#not-verified--open).
- **P2 is active.** `userinfo` GET landed in `75b8eb8`. Batch 41 adds form POST. OPTIONS and unsupported OAuth inputs stay on Django. Introspection and revocation still use Django.

### Next action

1. Done in batch 44: native code and refresh issuance with row-locked consumption.
2. Done in batches 44 and 45: introspection, revocation, preflight and the full P2 gate.
3. P3 interactive login (started in batch 46 with the static engine). The flow executor's `FlowPlan` is pickled into the session and the flow cache, so Rust must read and write Django-compatible model pickles (see `ak-pickle` write support). Start with the policy engine (non-expression policies), then `client_credentials`/`password`, then the default authentication flow's stages. Keep custom mappings under the P2 fallback until M9b and run the full P2 gate before P3 interactive login. The production delivery order remains governed by R5 and the open R6 decision.

## Batch 40 — 2026-11-30

- **User role PATCH.** Rust handles a superuser's role changes to another active user. The through-table writes follow CPython UUID set order, with Django's audit events before removal and addition. Create with roles, self, inactive and delegated mutations, filtered mutations and PUT use Django.
- **VERIFIED.** Candidate `b7f3058f1d475820` passed 1,784 User reads and all write groups (500 equal + 4 reference variations of 504, 457 Rust-served). Build, 32 unit tests, strict Clippy, session and logout state, and all three schema guards passed. The role-filter case returned 404 via Django and persisted the membership removal, matching both references. Baselines `e4d60ce2d9cc635b` and `8c1c703ff14decdb` caught missing coverage and the initial 200/404 disagreement. Reports are in `rust/target/m8-jobs/b7f3058f1d475820/`.
- The candidate was captured on `22d3f00`. The branch advanced to `ba3e12b` during the run, and every captured source and test input still matches the live checkout byte for byte. Acceptance follows the [M8 plan](docs/MIGRATION_PLAN.md#milestones) (blob `81b52bfb`).

### Exact next action

Continue explicit User `groups` writes in `core_users_write.rs`. Verify the `enable_group_superuser` ancestry check, ordered membership audit and outgoing sync tasks against the pinned Django serializer and signals. User PUT, deactivation and DELETE, wider certificate writes and the M9b-dependent webhook mapping remain open. Run the complete release-image API gate before closing M8.

## Batch 40 — 2026-12-01 — P2 part 1 (OIDC discovery, JWKS)

- **Discovery** (`views/oauth2_discovery.rs`): both URL forms; issuer per mode, absolute URLs from scheme/`Host`, signing algorithm from the loaded key (`keys.rs`: PKCS#8/PKCS#1/SEC1 through aws-lc; RSA 2048–8192, P-256/384/521), `scopes_supported` in Django's query order, `claims_supported` from the managed default scope mappings (matched by the SHA-256 of their expression; keys as the reference evaluates them for the anonymous user), encryption fields, CORS for redirect-URI origins, `json.dumps(indent=2)` (`pyjson.rs`). Custom mappings, unloadable/Ed25519 keys and 404 pages decline.
- **JWKS** (`views/oauth2_jwks.rs`): sig/enc JWKs for RSA and EC (aws-lc public numbers), `x5c`/`x5t`/`x5t#S256`, plain `json.dumps`, `Access-Control-Allow-Origin: *`.
- Fixture (`tests/api/populate.py`): five OIDC providers — RSA, ECDSA signing + RSA encryption with the global issuer, HS256, a custom mapping, Ed25519.
- Evidence: reads `oauth2_discovery` (discovery + JWKS) 538/538 equal, 236 Rust-served; clippy clean.

### Exact next action
P2 part 2, `userinfo` (`UserInfoView`, GET and POST): `protected_resource_view` (`extract_access_token`; `AccessToken.objects.filter(token=…)`; expired → 401 `invalid_token`; revoked → `SUSPICIOUS_REQUEST` event (decline at first); missing `openid` → `insufficient_scope`; `WWW-Authenticate: error="…", error_description="…"`), claims `{"sub": id_token.sub}` then each requested scope's mapping in `scope_name` order merged with `always_merger` (`ojson`), `nonce` if set; `TokenResponse` (plain `json.dumps`, `Cache-Control: no-store`, `Pragma: no-cache`), CORS for the token's provider. Managed mappings evaluated natively: openid/offline_access/authentik_api `{}`, email `{"email", "email_verified": False}`, profile (`name`, `given_name`, `preferred_username`, `nickname`, `groups` = `user.groups.all()` in DB order); entitlements and the proxy mapping decline at first. Needs fixture `AccessToken` rows (fixed token strings, scopes, `_id_token` with `sub`/`nonce`, expired and revoked variants) and api_diff cases that send the bearer token (the harness sends the case token as `Authorization: Bearer`, so the access-token strings can be used as case tokens). Then `token`, introspection, revocation; also the proxy 502 under load.

## Batch 39 — 2026-11-30

- **Certificate PATCH.** Name-only PATCH for an existing, unreferenced public RSA pair. Rust reuses the filtered lookup and checks object permissions, then locks the row, checks reverse references, recomputes the metadata and writes the audit event. Other key/PEM/PUT and referenced paths use Django.
- **Red baseline.** `b8666fd416970b44` used Batch 38's binary `544a829daa3daa44` with the new cases. It matched all expected responses and transitions, with the eight intended Rust route assertions failing. It supersedes `df79ab9ee644450d`, which exposed cross-case fixture timestamps that needed stable comparison.
- The stricter RSA signature check and stored invalid PEM, stored key and LDAP outpost fallbacks passed all 35 certificate cases on targeted `d69847c79530c9ed`. Build, 32 unit tests and strict Clippy passed on the same Rust bytes in `944bb61502ff2020`. Earlier candidate `7f75139a4afbf3e2` matched 488 writes and is stale after review found the parser mismatch.
- **VERIFIED.** Combined snapshot `bdaee96750732433-r2` (base `22d3f00`) passed all 15,768 reads and all write groups (486 equal + 4 reference variations of 490, 447 Rust-served). Build, 32 unit tests, strict Clippy, session and logout state, and all three schema guards passed. Rust served name changes and metadata repair. Django handled the stored key, invalid signature metadata, Brand and LDAP references. The LDAP case emitted `authentik.outposts.tasks.outpost_send_update`. Results are in `rust/target/m8-jobs/bdaee96750732433-r2/`. The live tree has Batch 40 source/test changes that are outside this evidence. See [M8 acceptance](docs/MIGRATION_PLAN.md#milestones) (blob `81b52bfb`).

## Batch 39 — 2026-11-30 — P1 closed

- **`GET flows/instances/`** list and retrieve by slug (`views/flows_instances.rs`): `FlowSerializer` with `background_url`/themed URLs, `cache_count` (planner cache keys), `export_url`, and the prefetched `stages`/`policies` in Django's row order — the policy prefetch is Django's captured SQL (`views/sql/policy_prefetch.sql`, `InheritanceAutoManager` joins every policy subclass). m2m orderings decline.
- **Full gate closing P1**: reads 16 925 equal + 3 nondeterministic (flow `export`, Django-served) + **1 different** of 16 929; writes 500 equal + 4 nondeterministic of 504; session, logout and schema clean. The one difference was a **502 from the candidate's proxy to gunicorn** on a Django-served path (`core/groups/<pk>/used_by/`) under the gate's load (12 jobs, 2 gunicorn workers); `core_groups` re-run twice: 1 010/1 010 equal. Open item: reproduce and fix proxy 502s under load (M2 forwarding), since production could see them.
- Rust now serves the page-load reads of every interface page: `users/me` (32/33 cases), `brands/current`, `root/config`, `flows/instances` (1 024 of 1 161 cases; the rest CSRF-invalid cookies, m2m orderings, and Django-only actions).

### Exact next action
P2 (OAuth2/OIDC non-interactive): discovery (`.well-known/openid-configuration`, which evaluates every scope mapping with the anonymous user: managed default mappings natively, custom ones decline), JWKS (`x509-parser` is in the workspace), then `userinfo`, `token`, introspection and revocation. Also: chase the proxy 502 under load.

## Batch 38 — 2026-11-30

- **User POST.** Rust creates supported active users when `groups` and `roles` are omitted. Both saves, the unusable password, audit events, policy cache invalidation and outgoing sync tasks share the write transaction. The response reflects the second save. Django handles inactive users and explicit membership writes.
- **Public RSA certificate POST.** Rust accepts one supported RSA PEM without `key_data`, derives the key type, exact expiry, simple CN/O/OU subject and both fingerprints, then writes the audit event. Other key or PEM forms stay with Django. The harness compares certificate expiry literally, tests authorization and verifies fallback for DER with an extra sequence element.
- **VERIFIED.** Frozen candidate `544a829daa3daa44` (base `22d3f00`) passed the build, 32 `ak-api` unit tests, strict Clippy, all three schema guards, and session and logout state. All write groups matched (470 equal + 4 reference variations of 474, 439 Rust-served). All 2,878 user/certificate reads matched. User POST with a delegated add grant and public RSA certificate POST returned 201 via Rust. An extra DER element returned 400 via Django. Reports and manifest are in `rust/target/m8-jobs/544a829daa3daa44/`.
- This supersedes `4f78afcf04675f7b`, whose write run exposed two fixture dependencies and unrelated Django worker startup writes. The API differential now holds Gunicorn workers stable and uses fixtures that survive earlier write groups. Acceptance follows the [M8 plan](docs/MIGRATION_PLAN.md#milestones) (blob `81b52bfb`) and [write differential](docs/TEST_STRATEGY.md#write-differential-m8).

### Exact next action

Batch 39 covers name-only PATCH of an unreferenced public RSA certificate. Run a new combined-tree differential after it lands. User membership writes, PUT, deactivation and DELETE remain open. Keep webhook expression validation tied to M9b and run the full release-image API gate before closing M8.

## Batch 38 — 2026-11-30 — P1 part 1 (page-load reads)

- **`GET core/users/me/`** (`views/core_users_me.rs`): `UserSelfSerializer` (groups/roles by name through ancestry, avatar, uid, `system_permissions` from guardian's `get_perms` — inactive none, superuser all, else role model permissions — sorted, as one of Django's per-process orders), `settings` as `deepmerge.always_merger` of brand, groups by name and user attributes (`ojson`: order- and text-preserving JSON). The view's `session.modified = True` saves the session after it (`ak_auth::session::Resolved::save_if_modified`, `State::mark_modified`). Impersonation declines.
- **`GET core/brands/current/`** and **`GET root/config/`** (`views/page_load.rs`): static/passthrough file URLs with `web.path`, themed URLs, tenant footer links and public flags, `ui_theme`'s raw value, skipped null flows; the config's per-process part (`RootConfig`: error reporting, storage manageability by mount check, GeoIP/ASN readers, debug, enterprise, cache timeouts) comes from the server, `can_impersonate` from the tenant. Uploaded (file/S3 backend) logos decline.
- Evidence: reads `core_users` + new `page_load` endpoint 1 868/1 868 equal (`users/me` 32 of 33 Rust-served; page_load 65 of 84 — the rest are the usual declines: format override, expired token, invalid CSRF cookie, outpost identity); session and logout state ok; clippy clean.

### Exact next action
P1 part 2: `flows/instances/` list/retrieve (`FlowViewSet`), then the full `tests/api/run.sh` gate closing P1.

## Batch 37 — 2026-11-30

- **Group DELETE with parentage.** The collector now records both parentage directions, emits each node's deletion event before the Group event, and removes the collected rows in Django's order. PostgreSQL refreshes ancestry through the existing trigger. Other references still use Django. Baseline `461330c518c52f14` failed the four new Rust route checks as expected.
- **Certificate key-pair DELETE.** Rust serves permitted detail deletes for unreferenced pairs and reuses the read-side lookup filters. The audit event uses the stored `name`. Referenced pairs and other certificate write methods use Django. Baseline `5ff794a5bf42ee7b` failed the three new Rust route checks. `4074d151d08fbfe2` caught the audit name mismatch before correction.
- **Combined evidence.** Candidate `b7858b4b70e8c26b` passed 32 unit tests, 2,104 read cases, all schema checks, and the writes gate (449 equal and 3 reference variations). Its source manifest and logs are under `rust/target/m8-jobs/b7858b4b70e8c26b/`.
- **VERIFIED.** Candidate `74db241d13db0e6a` passed the build, 32 unit tests, and all write groups (451 equal + 3 reference variations, 424 Rust-served). Both new delete paths were Rust-served, an object-level view-only grant returned 200 on GET and 403 on DELETE, and the referenced certificate used Django. All three schema guards matched. A deferred foreign-key violation permits fallback after PostgreSQL confirms rollback. The earlier read evidence applies to the unchanged read implementation. Strict `ak-api` Clippy passed on the lint-only follow-up. Reports are in `rust/target/m8-jobs/74db241d13db0e6a/`.

### Exact next action

Resume remaining User writes from the actual local User delta. Before adding new paths, verify which create and update hooks are already wired into routing. Continue certificate create/update with the pinned PEM metadata and outpost signal contract, and keep webhook expression validation tied to M9b. Close M8 against the full [read and write API gate](docs/TEST_STRATEGY.md#write-differential-m8).

## Batch 37 — 2026-11-30 — M8 closed (P0)

- **Full gate on the combined tree: reads 15 768/15 768 equal; writes 500 equal + 4 nondeterministic (Django-served) of 504, 457 Rust-served; session state, logout state and schema guard clean.** Clippy `-D warnings` clean on `ak-auth`, `ak-api` and the server; `cargo test -p ak-api` 32 passed.
- A second parallel Codex session (started after the owner chose a single agent) kept editing this checkout. Its work was partly swept into `ba3e12b` by `git add -A` before it was finished, so that commit's message under-describes it. That work, now complete and verified by this gate: user create and `roles` writes (`core_users_write.rs`), certificate-key-pair writes (`crypto_certificatekeypairs.rs`), group deletes with parentage nodes, and their case groups and coverage assertions in `write_diff.py` (each Rust route a case expects is asserted, not just equality). The first gate run had used a binary built before Codex's last edits and reported 37 coverage failures (no Django difference); rebuilt, they pass.
- The server logs every decline's reason at `warn` when `AUTHENTIK_RS_API_TRACE` is set (harness only), so a missing Rust route is diagnosable from `docker logs`.

### Exact next action
P1 (docs/MIGRATION_PLAN.md, "Production-first order"): page-load reads `core/users/me/` (forces a session save; `system_permissions` is set-ordered), `core/brands/current/` (file manager URLs, tenant flags), `root/config/` (capabilities), `flows/instances/`. Batched: one fast differential per 3–5 units.

## Batch 36 — 2026-11-30

- **User PATCH, part 1.** The local changes on `22d3f00` cover supported updates to a user's own fields while the user stays active. Deactivation, replacing group or role memberships, and the other write methods still use Django. Candidate `acfd06216bf4c3ca` built successfully, passed 32 `ak-api` unit tests and matched all 42 cases in `users` (35 Rust-served). All three schema guards matched. The source manifest and logs are under `rust/target/m8-jobs/acfd06216bf4c3ca/`.

### Exact next action

Continue [M8](docs/MIGRATION_PLAN.md#milestones) with group deletes that remove parentage nodes and with unreferenced certificate-key pair deletes. Verify the combined candidate against Django's events, tasks and row changes. Keep the remaining User writes, referenced certificate operations and webhook mappings on the milestone backlog.

## Batch 36 — 2026-11-30

- **User writes, part 1** (`views/core_users_write.rs`): `PATCH` of `username` (150, unique), `name`, `is_active`, `last_login`, `email` (`emailvalidator`: Django 5.2.17's `EmailValidator`, 560 vectors), `attributes`, `path` (`validate_path`), `type` (`validate_type`; changing an internal user *to* internal service account is allowed on update, as upstream), `validate()`'s internal-service-account refusal, `last_updated` (`auto_now`, new `Spec.auto_now`). `post_save`: policy cache, sync direct dispatch. `_set_password`'s second save (an empty password becomes `make_password(None)`) with its own receivers and audit event. Declined: deactivations (token deletion, SAML logout, session deletion), `groups`/`roles`, `PUT`, create, delete, emails whose gravatar is not cached.
- **Bug fixed since M7**: the avatar cache `touch()` bound the key without `make_key`'s prefix, so it never touched a row (Django cuts the entry to 300 s on every hit). The read differential compares responses only; the write differential found it.
- Harness: unusable passwords (`!` + 40 alphanumerics) normalize to `<unusable password>` — before that, the random second-save password made every user save "nondeterministic" and hid the missing second save; the report is written before the self-test so a void run is readable.
- Evidence: all 12 write groups 439 equal + 3 nondeterministic (Django-served) of 442, 410 Rust-served; users 42/42 equal; clippy clean; `cargo test -p ak-api` 32 passed.

### Exact next action
The plan changed to the production-first order (docs/MIGRATION_PLAN.md, "Production-first order"): P0 is the full `tests/api/run.sh` gate closing M8 at what is ported; user relations and the other admin writes move to P8. Then P1 (page-load reads: `users/me`, `brands/current`, `root/config`, `flows/instances`), with units batched (one fast differential per 3–5 units).

## Batch 35 — 2026-11-30

- **Group relation writes** (`views/core_groups_write.rs`): `parents`, `users` (with `PUT`'s `default: list`) and `roles` are `set()` as Django's `ManyRelatedManager` does: model order on a create (`roles`, `parents`, `users`), serializer order on an update; `pre_remove`/`pre_add` send `AuditMiddleware`'s `model_updated`, removed `GroupParentageNode`s get the collector's `model_deleted` events, and `users`' `post_remove`/`post_add` send the sync providers' `*_sync_m2m_dispatch` with `pk_set` in CPython's set order. `validate_users`/`validate_parents`/`validate_roles` are ported; `children` is read-only (a reverse relation through a custom model). `PUT` is served.
- **Token writes** (`views/core_tokens_write.rs`, started by a parallel Codex session and verified here): unmanaged API-token create/PATCH/delete for active superusers; other token writes stay with Django.
- Renders run on the write's transaction before commit (cache and avatar helpers take the connection), fixing a replay where the response saw committed state Django had not.
- **Fixed after the merge of the two sessions' trees**: the server no longer compiled (`forward_request` not a `Handler`): generic `Acquire<'c>` executors in `avatar::resolve`/`cache::apply` made `ak_api::serve`'s future not `Send` for every lifetime. They take `&mut PgConnection`; a test-build check (`serve_is_send`) now names that cause directly. Also `install_id`'s `impl Trait` parameter (clippy).
- Harness: task messages are compared opcode by opcode (`pickle_ops`), so dispatched actors' arguments are checked, not just presence; placeholders are numbered per case; WebSocket channel membership churn is dropped; compose namespace, ports and report paths are configurable (`API_PROJECT`, `API_PORT_OFFSET`, `API_REPORT_DIR`, …; defaults unchanged); expected status and Rust coverage are asserted per case.
- Evidence (combined tree): `quick.sh` over all 11 write groups 396 equal + 4 nondeterministic (all Django-served) of 400, 373 Rust-served; reads for the 8 touched endpoints 8 044/8 044 equal, session and logout state ok, schema guard clean; clippy `-D warnings` clean on `ak-auth`, `ak-api` and the server; `cargo test -p ak-api` 31 passed.

### Exact next action
Close M8: the remaining ported viewsets' writes (users, certificate key pairs, notification webhook mappings — the latter needs expression validation, M9b), group deletes with parentage, then the full `tests/api/run.sh` (reads + writes) as the M8 gate.

## Batch 34 — 2026-11-30

- **Group writes, part 1** (`views/core_groups_write.rs`): create, PATCH and delete of `name` (unique, "Group with this name already exists."), `is_superuser` (`validate_is_superuser`: `enable_`/`disable_group_superuser`, model-wide or on the group) and `attributes`. A body naming `parents`/`users`/`roles`/`children`, and any `PUT` (their `default: list` clears relations), decline; on a create those defaults set nothing. `AgentAuth` declines.
- `post_save`, in app order before `AuditMiddleware`'s event: `invalidate_policy_cache` (regex delete of `user_app_cache_key("*")` cache rows), then each outgoing sync provider type with a row sends `*_sync_direct_dispatch("authentik.core.models.Group", UUID)`. The fixture has a provider of every type, so every group save enqueues three tasks, all byte-identical to Django's.
- A delete takes the members' and roles' through rows; parentage nodes decline, and sync mappings or other references decline through `referenced_elsewhere`.
- Engine: `Resource::post_save` (receivers before the audit event), `validate_field` gets `self.instance`. Harness: `num_pk` of a fresh group follows its pk's placeholder.
- Evidence: `quick.sh groups` 45 equal + 1 nondeterministic (`grp user role`, Django-served) of 46, 38 Rust-served; clippy clean.

### Exact next action
Group writes, part 2: the relations. `users`/`roles` (auto-created through rows) and `parents`/`children` (`GroupParentageNode`, a real model with UUID keys and a trigger refreshing `authentik_core_groupancestry`), `validate_users`/`validate_parents`/`validate_roles`, `PUT`'s list defaults, and `m2m_changed`'s `model_updated` events for `Group` (`pre_add`/`pre_remove`/`post_clear`) plus the sync providers' `*_sync_m2m_dispatch` for `User.groups`.

## Batch 33 — 2026-11-30

- **Brand writes** (`views/core_brands_write.rs`): `domain` with its validators replaced by a plain `UniqueValidator` ("This field must be unique.", checked against rows the database lets repeat), `validate()`'s single default brand, the six flow keys, `default_application`, `web_certificate`, the `client_certificates` m2m, `attributes`, and `Brand.__str__` ("Default brand" / "Brand <domain>") in audit events (`Name::Fn`).
- **`filename`**: `validate_file_name` for every `FileField` (passthrough `fa://`/`http:`/`https://` and `/static` names, then the upload-path rules with `PurePosixPath` semantics); 52 vectors from the reference (`tests/differential/filename/gen.py`).
- Engine: `validate_attrs` is async with the database and `self.instance`; validators return owned messages. The write futures in `serve_inner` are boxed: it had grown to a 513 KB stack frame (`clippy::large_stack_frames`).
- Evidence: `quick.sh brands,transports` 72/72 equal, all Rust-served; clippy `-D warnings` clean on `ak-api` and the server; `cargo test -p ak-api pyset urlvalidator filename` passes.

### Exact next action
Groups writes (the `parents`/`users`/`roles` m2ms, `validate_is_superuser`/`validate_users`/`validate_parents`/`validate_roles`, `m2m_changed` audit events for `Group`, `policies/signals.py`'s cache invalidation on `post_save`), then tokens (random keys need a harness normalizer), then the full `tests/api/run.sh` at the end of M8.

## Batch 32 — 2026-11-30

- **Verified `9115aed` (entitlement writes)**, which had been committed without a run. Its harness crashed (entitlements serialize `pbm_uuid`, not `pk`; a raw body's `%s` was never filled), and once it ran, 5 cases differed: authentik's `ModelSerializer` maps every model `JSONField` to `JSONDictField` (`is_dict`), so a non-dict `attributes` is a 400. `Kind::Json` now does that.
- **Notification rule writes** (`views/events_notification_rules_write.rs`) and **transport writes** (`views/events_notification_transports_write.rs`) on the engine. New engine pieces:
  - `Kind::Choice`, nullable `ForeignUuid`, `Kind::ManyUuid` (m2m to UUID keys), `Kind::CharWith` (a model validator joined with the unique/length messages, skipped for blank values as DRF does), `PyDefault::Bool`;
  - `Resource::validate_attrs` (`Serializer.validate`, after the validators), and `render` gets the request's query (`GroupSerializer`'s `include_*`);
  - `set_m2m` over int or UUID keys.
- **`pyset`** is generic: `UuidSet` hashes `hash(uuid.int)`. Checking it against CPython found a latent bug for ints too: `set_difference_update_internal` resizes away more than 1/4 dummies, which reorders the table. Also the MINSIZE no-op resize and `freeslot` = last dummy. 290 int + 132 UUID vectors (`tests/differential/pyset/gen_uuid.py`) match.
- **`urlvalidator`**: Django 5.2.17's `URLValidator` as `DomainlessURLValidator` uses it, for ASCII values (others decline); 471 vectors from the reference (`tests/differential/urlvalidator/gen.py`).
- `email.template_dir` in the config schema; non-built-in `email_template` values decline while that directory holds `.html` files.
- Harness: raw bodies resolve placeholders; lookups for rules, transports, mappings; host-visible `TMPDIR` is needed when Docker runs on another host (`TMPDIR=~/.cache/ak-tmp`).
- Evidence: `quick.sh entitlements,rules,transports` 131 equal + 1 nondeterministic (`ent user role`, Django-served) of 132, 125 Rust-served; schema guard clean. `cargo test -p ak-api pyset urlvalidator`, clippy `-D warnings` clean.

### Exact next action
More viewset writes on the engine with `quick.sh`: groups (m2m users/roles audited through `m2m_changed`, which `should_log_m2m` logs for `Group`), tokens, brands. Full `tests/api/run.sh` at the end of M8.

## Batch 31 — 2026-11-01

- **Write engine** (`ak_api::crud`). A viewset is now a `Spec` (model, writable fields in serializer order, unique messages, audited or not) plus a `Resource` (`find`, `render`, `collect`). The engine runs permission/`get_object()`, validation with all field errors, the InitialPermissions check, then `save()` + audit event + m2m `set()` in one transaction, and the collector for deletes.
  - `save()` writes every column with the values read, through `to_jsonb`/`jsonb_populate_record`, so there is no per-table SQL.
  - Roles, notifications and InitialPermissions moved onto it: the view code went from 1 265 to 560 lines, and the differential decides all 125 write cases exactly as before.
- **Fast loop**:
  - `tests/writes/quick.sh <groups>` builds a debug binary incrementally, mounts it into the candidate image (`CAND_BINARY`, `compose.binary.yml`) and replays only those write groups (`WRITE_ONLY`). There is no image build; a run takes about 90 s.
  - `write_diff.py` keeps one `psql` session per database (4 ms per query instead of 90 ms for each `docker exec`) and asks the three stacks at once per case: the writes phase went from 108 s to 19–24 s.
  - Cases are grouped (`roles`, `notifications`, `initial_permissions`), each self-contained.
- Evidence: full run on a release image, reads 15 768/15 768 equal; writes 124 equal + 1 nondeterministic of 125 (115 Rust-served); session and logout state ok, schema guard clean. The read cases phase took 777 s this run (355–418 s before), with no read code changed; this is not yet explained.

### Exact next action
Port the next viewsets on the engine with `quick.sh`, adding field kinds as they come up (choice, JSON dict, integer, nullable FK, multi-table inheritance for `PolicyBindingModel` children): application entitlements, notification rules and transports, then groups, tokens, brands.

## Batch 30 — 2026-11-01

- **M8 part 6, InitialPermissions writes**: create, update (PUT/PATCH) and delete are served from Rust (`views/rbac_initial_permissions_write.rs`). They cover `CharField(max_length=150)` + `UniqueValidator`, the `role` `PrimaryKeyRelatedField` (read as `UUIDField.to_python`), and the `permissions` `ManyRelatedField`, then `permissions.set()` in Django's order.
- **`ak_api::pyset`**: CPython 3.14's int `set`. Django inserts m2m rows in the order of `target_ids.difference(…)`, and the through rows' ids follow it. It is verified against 290 orders recorded with the reference image's Python 3.14.5 (`tests/differential/pyset/gen.py`).
- Harness:
  - JSON bodies resolve `{role:…}`/`{initial:…}` per stack.
  - The reference's IPC brand-polling `system_exception` events (open item "Brand TLS polling") are dropped as background writes, with their dispatch task (matched through the pickled event UUID) and log. Before this, one such event on ref shifted the placeholders of every later case.
- Evidence: full run, reads 15 768/15 768 equal; writes 124 equal + 1 nondeterministic of 125 (115 Rust-served, including all 50 InitialPermissions cases except a declined list-valued `role`); session and logout state ok, schema guard clean.

### Exact next action
Speed (owner asked why it is slow):
- a generic CRUD layer for plain `ModelViewSet`s (field descriptors: char/bool/int/FK/m2m/JSON, validators, audit, the m2m `set()`), so each simple viewset is a descriptor plus cases;
- a per-viewset subset run of the differential for iteration, with the full run once per batch.

Then the remaining writes (transports, rules, groups, users, tokens, brands …).

## Batch 29 — 2026-11-01

- **M8 part 5, notification writes**: `PUT`/`PATCH`/`DELETE events/notifications/{pk}/` and `POST events/notifications/mark_all_seen/` are served from Rust (`views/events_notifications_write.rs`). Notifications are unaudited and unsignalled, so each write is one statement. The PATCH response serializes the stored row; `mark_all_seen`'s 204 keeps `Content-Type`, as Django's does.
- `ak_api::write` gains `CharField` (blank, null, `max_length`), `Input` (absent/null/value) and `boolean_field` (DRF 3.16.1's parsing). Role writes use the same `CharField`.
- Harness: the write differential compares `Date`/`X-Authentik-Id`/`X-Request-Id` for presence instead of dropping them, and resolves fixture notifications by body (their UUIDs change when the fixture is rebuilt).
- Evidence: full run, reads 15 767 equal + 1 nondeterministic; writes 74 equal + 1 nondeterministic of 75 (66 Rust-served). Session and logout state ok, schema guard clean.
  - Read noise: `rbac/permissions?page_size=7&page=100`. Django orders by `name` alone, 5 names are duplicated, and ref and ref2 disagree on the tie.
  - Write noise: the declined anonymous PATCH, where Django's own 500 embeds a memory address.
- Latency: notification PATCH 4.0 ms vs Django 47.4, `mark_all_seen` 3.1 vs 39.2.

### Exact next action
M8: the writes of the remaining ported viewsets. Next are InitialPermissions (needs CPython's int-set iteration order for its m2m inserts), transports and rules (validation), then groups/users/tokens/brands. After that, `InitialPermissions` assignment and session writes with CSRF.

## Batch 28 — 2026-11-01

- **M8 part 4, the first writes**: `rbac/roles` create, update (PUT/PATCH) and delete are served from Rust (`ak_api::write`, `views/rbac_roles_write.rs`).
  - DRF's order: authentication, `has_permission`, `get_object` with the object permission, `ORJSONParser`, `CharField` + `UniqueValidator`, `save()`.
  - `AuditMiddleware`'s `model_created`/`model_updated`/`model_deleted` events, each with its dispatch task, all in one transaction with the row change.
  - A delete reproduces Django's `Collector`: `pre_delete` events (RoleModelPermission, InitialPermissions, then the role) and the deletes in `sort()` order (group/user roles, InitialPermissions' m2m rows, object and model permissions, InitialPermissions, the role).
  - The server buffers a write's body (declared length ≤ `DATA_UPLOAD_MAX_MEMORY_SIZE`) so a decline still forwards it whole. A 204 carries no length, as Django's does.
  - Declined: session writes (CSRF not ported), bodies other than a UTF-8 JSON object, orjson's refusals, floats/`-0`/NUL in `name`, and any request where `InitialPermissions` would apply to a created row.
- **Write differential** (`tests/writes`): triggers record every row change per case on ref, ref2 and cand. Fresh UUIDs are numbered per stack and new timestamps become `<now>`. A self-test seeds five differences (value, dropped row, order, reference, status) and requires all to be found. `run.sh` runs it after the reads (`API_SUITES`).
- Evidence: full run 15 768/15 768 reads equal, 43/43 writes equal (39 Rust-served, the 4 others correctly declined), session and logout state ok, schema guard clean on all three databases.
- Write latency, median on the same stacks: create 3.9 ms vs Django 58.9, PATCH 4.2 vs 60.0, DELETE 4.5 vs 61.9 (about 14×).

### Exact next action
M8: the writes of the other ported viewsets (groups, users, tokens, brands, …), then `InitialPermissions` assignment and session writes with CSRF.

## Batch 27 — 2026-11-01

- Read-API performance: the one-connection-per-request pool of batch 26 still paid per request for the handshake, SCRAM, the `SET`s and statement preparation, which is most of a short request's time. `ak_common::db::api_pool` keeps connections and reuses them. It is bounded like Django's web process, closes them after 5 minutes idle, and caps their age at 30 minutes or `conn_max_age`. `request_scoped` is removed.
- Median latency against Django on the same stacks: `rbac/roles` 4.1 ms vs 45, `rbac/permissions` 5.3 vs 47, `events/events` 4.3 vs 46, `core/users` with avatars 8.9 vs 71. That is 8–11× faster, up from 1.5–2× in batch 26.
- The full API differential is 15 768/15 768 equal, with clean session and logout state checks. The cases phase takes 418 s.

### Exact next action
M8: the first write endpoints of the ported viewsets (create/update/delete): `model_created`/`model_updated`/`model_deleted` events (`AuditMiddleware`), cache invalidation and `InitialPermissions`, with a state-transition differential.

## Batch 26 — 2026-11-01

- **Found by profiling the read API**: with `conn_max_age: 0`, the vendored pool closes a connection on every release, so each Rust-served request opened about 11 PostgreSQL connections. Django opens one per request.
- `ak_common::db::request_scoped` gives each read-API request one connection, opened on first use and closed at the end (`core.rs`), matching Django's semantics.
- Results: Rust-served requests went from about 110 ms to about 34 ms (Django 51–64 ms). The full API run takes 573 s instead of 995 s, and decides all 15 768 cases identically to the previous run on the same fixture.

### Exact next action
M8: the first write endpoints of the ported viewsets (create/update/delete). That means `model_created`/`model_updated`/`model_deleted` events (`AuditMiddleware`), cache invalidation and `InitialPermissions`, with a state-transition differential.

## Batch 25 — 2026-11-01

- **API differential speed-up**, with nothing loosened:
  - the three stacks are fetched at once per case (each still sees every token's requests in order);
  - `API_JOBS=16` and `WEB_WORKERS`;
  - a cached fixture, keyed by the reference's exact data minus the worker's churn tables, plus the image and every input script; at most 6 hours old; `API_FRESH=1` rebuilds;
  - `[timing]` per phase;
  - `compare_reports.py`.
- On one fixture, the old and new pipelines decide all 15 768 cases identically, at 995 s against 1 101 s.
- The bottleneck is the candidate: Rust-served requests take about 2× Django's time.
- Product change: the database pool is sized like Django's web process (`web.workers × web.threads`, default 8) instead of 4.
- Harness: `users/me/` `system_permissions` is compared as a multiset (it is set-ordered in Django), so a full run is now 15 768/15 768 equal, with no nondeterministic bucket.
- Corrected an assumption: building the fixture takes 50 s, not about 8 minutes.

### Exact next action
Profile `ak-api`'s per-request work (queries per request, tenant/license/subject lookups repeated per request). That is the remaining speed lever for both the harness and production. Then the first write endpoints (M8).

## Batch 24 — 2026-11-01

- **M8 part 3**: `ak_events::event` (the `Event.new().from_http()` writer) and `ak_events::logout` (the middleware logouts and flush) are done, and `ak-api` now serves the inactive-user 400 and the broken-binding redirect.
  - `ak_auth::session::Resolved` gains `flush`.
  - `binding::Broken` carries `to_event()`'s values, and the ASN/GeoIP dict helpers moved to `ak_auth::binding`.
  - `ak-geoip` exposes location and city name.
- Evidence: `tests/events/run.sh` has 847 events identical and 12 logouts (10 identical, 2 correctly declined). The full API run has 15 759 equal + 9 nondeterministic responses, an equal logout state ref vs cand, and a clean schema guard.
- Findings:
  - `BoundSessionMiddleware` uses Django's own `AuthenticationMiddleware`, so there is one event, even for an inactive user.
  - `FlowPlan` pickles `(None, slots)` state.
  - Go's brand TLS watcher polls the brands API, whose 500s write events that our server does not (open item in COMPATIBILITY_REPORT).
  - Formatting: `ak-api` uses default rustfmt, and the nightly config's `format_strings` corrupts its SQL strings.

### Exact next action
The first write endpoints of the ported viewsets (create/update/delete): `model_created`/`model_updated`/`model_deleted` events (`AuditMiddleware`), cache invalidation and `InitialPermissions`, with a state-transition differential.

## Batch 23 — 2026-11-01

- M8 foundations:
  - `ak_pickle::write`: CPython 3.14 protocol 5, byte-identical on image-generated vectors, including a dramatiq `Tenant` message (`732164f`);
  - `ak-events` with `task::enqueue`: `PostgresBroker.enqueue`, the `Task` row and `TaskLog`, byte-identical on a live stack (`bb5e8f5`).
- Python interns identifier-like strings, so equal ones are one object and a repeat is a memo reference (`Obj::Interned`).

### Exact next action
The `Event` writer (`Event.new().from_http()`: context sanitizing, user, brand, GeoIP/ASN, client IP, expiry), then logout/flush on it, then a state differential over the events, tasks and sessions tables.

## Batch 22 — 2026-11-01

- M8 part 2: modified sessions are saved from Rust. When `last_ip` changes, Rust writes the columns and refreshes the cookie for the DRF user; `session_data` is kept as stored. Django's re-pickle is nondeterministic in CPython, so the contract is semantic equality, recorded in DATABASE_CONTRACT. Saves are declined for unreadable data, keys `create_model_instance` would move, unknown classes and unknown expiry types.
- Bug found while testing: a recursion limit in the class check (`depth > 200`) rejected real flow-history sessions. The walk is now iterative and cycle-safe.
- Evidence: the full run has 15 607 cases (15 598 equal, 9 nondeterministic `users/me/`), and the first request of each moved session is Rust-served and equal. `session_state.py` compares the saved rows on ref and cand: all equal, and both seeded tampers are detected.

### Exact next action
M8 part 3: logout and flush (inactive user, broken binding), with the `user_logged_out` event and its signals, then the first write endpoints with a state-transition differential.

## Batch 21 — 2026-11-01

- M8 part 1: the read API serves session-cookie requests. M5's `session::resolve` runs before the view, `process_response` after it (including the cookie deletion for an empty session), and DRF's `SessionAuthentication` applies when there is no bearer credential. Declined: sessions Django would modify, flush or impersonate, outpost client-IP overrides, and invalid CSRF cookies. The CSRF case was a latent M7 gap.
- Supporting changes:
  - config schema: `events.context_processors`, `sessions.unauthenticated_age`, `cookie_domain`;
  - `ak_auth::python::timedelta_seconds`, a port of `timedelta_from_string` with test values checked in the image;
  - GeoIP is opened once in the server.
- Evidence: `tests/api/sessions.py` makes real logins on the reference before the dump. Session and CSRF variants cover a fifth of every endpoint's cases. The full run has 14 963 cases, all equal except 7 nondeterministic Django-served `users/me/`.

### Exact next action
M8 part 2: a pickle writer for session data, identical to CPython's protocol 5 for the types sessions hold, so that modified sessions (`last_ip` updates) can be saved. Then logout/flush with its `user_logged_out` event, then the first write endpoints.

## Batch 20 — 2026-10-31

- M7 is **done**. Added `rbac/permissions/assigned_by_roles` (with `model_choices()` generated into `registry.rs` from `baseline/inventory/model_choices.json`) and `core/application_entitlements`. A full run of the 15 viewsets has 13 192 cases; 13 188 are equal and the 4 others are Django-served `users/me/`. Rust answered 12 676.
- Carve-outs, with their target milestones, are in COMPATIBILITY_REPORT ("M7 closed"): `core/applications` and `user_consent` go to M9/M9b, `authenticated_sessions` to M8, and `rbac/permissions/roles` waits for the model `__str__` port.

### Exact next action
M8: write endpoints and their side effects (signals, events, cache invalidation), starting with sessions (the session cookie is still declined everywhere). That also brings `authenticated_sessions`.

## Batch 19 — 2026-10-31

- M7 part 5: `core/tokens`, `events/events` (with the R2 `autocomplete`, including the `SELECT DISTINCT app` options), `events/notifications` and `events/rules` are served from Rust. The full parallel run has 12 393 cases; all are equal except Django-served `users/me/`. The 13 differences that run found in notifications and rules were fixed, and those two endpoints re-run at 1 241/1 241 equal.
- Bugs found and fixed:
  - DRF registers `rbac/permissions/roles` and `/assigned_by_roles` ahead of `rbac/permissions`, so those paths are now declined;
  - `ModelChoiceField` does check for NUL;
  - a join that the filterset adds must not exist yet when `ObjectFilter` runs its `exists()` (new `DjangoQuery::demote_join`).
- The harness now runs tokens in parallel (`API_JOBS`, default 8). On one image it produced the same buckets and the same Rust-served set as the sequential run, and a full run takes about 15 minutes instead of about 50.
- `core/applications` is deferred to the policy-engine milestone: its list evaluates policies, and expression policies are Python.

### Exact next action
`core/authenticated_sessions`, `core/application_entitlements`, `rbac/permissions/roles`, `rbac/permissions/assigned_by_roles`; then close M7 with a list of what stays on Django and why.

## Batch 18 — 2026-10-31

- M7 part 4: `core/users` and `core/groups` are served from Rust, including the reproduced R2 `autocomplete`. The full read-API run is **9 431 equal + 3 nondeterministic of 9 435**, with 9 004 answered by Rust; the one difference is `users/me/`, which Django serves and whose `system_permissions` order varies. The schema guard is clean.
- New in `ak-api`:
  - `cache.rs`: Django's Postgres cache (key format, pickle subset, `get`/`has_key`/`touch`, with writes queued until the response is certain);
  - `avatar.rs`: every `get_avatar` mode, lxml-identical initials SVGs;
  - `UserSerializer`, `GroupSerializer`, `PartialGroupSerializer`, `PartialUserSerializer` and `RelatedGroupSerializer`, with Django's exact prefetch SQL;
  - more django-filter kinds (startswith, isnull, `MultipleChoiceFilter`, int- and field-keyed `ModelMultipleChoiceFilter`);
  - `run.sh` takes `API_ONLY`.
- Found while doing it:
  - `etree.tostring` writes non-ASCII as character references;
  - `IsoDateTimeField` rejects a blank value;
  - `touch()` cuts the 8-hour avatar cache entry back to 300 s on every hit.

### Exact next action
Port `core/tokens` (`user_obj` through `UserSerializer`), then `core/applications` and `events/events` (QL `autocomplete` with the `SELECT DISTINCT app` options).

## Batch 17 — 2026-10-31

- M7 part 3: four more viewsets read from Rust: `core/brands`, `events/transports`, `propertymappings/notification` and `crypto/certificatekeypairs`. The whole read API passes `tests/api/run.sh` with **7 089/7 089 equal** (6 925 Rust-served); the schema guard is clean on all 3 databases.
- New `ak-api` pieces:
  - `filters.rs`: generic django-filter fields (`CharFilter`, `ChoiceFilter`, both boolean widgets, `UUIDFilter`, FK and m2m `ModelChoiceFilter`);
  - `drf::datetime`;
  - `DjangoQuery` versions of `ObjectFilter` and `SearchFilter`;
  - router support for `detail=False` actions (`brands/current/`, `certificatekeypairs/generate/`).
- Found while doing it:
  - Booleans generated from `filterset_fields` use `BooleanWidget` (`true/false/1/0`), while declared filters use `NullBooleanSelect` (`2/3`).
  - Django picks which of several invalid m2m values to report in per-process hash order, so Rust declines that case.
  - `jsonb` stores `1e20` as an integer, which orjson cannot render (Django 500).
- **R2 decided: reproduce** the Enterprise QL `autocomplete` (owner). It is specified in MIGRATION_PLAN R2: users and groups are static, and events adds `SELECT DISTINCT app … ORDER BY app`.

### Exact next action
Port a `UserSerializer` (avatar providers; gravatar is a cached outbound check). Then serve `core/users` and `core/groups` with the reproduced `autocomplete`, followed by `core/tokens`, `core/applications`, `events/events` and the remaining `events` viewsets (`events/rules` embeds `GroupSerializer`).

## Batch 16 — 2026-10-31

- M7 part 2: `rbac/permissions` (`DjangoQuery` emits Django's exact SQL so ordering ties match) and `rbac/initial_permissions` (nested `PermissionSerializer`, `Permission` default ordering) are verified. All RBAC read endpoints pass: **3 570/3 570 equal**, 3 524 Rust-served, schema clean.
- New `ak-api` pieces: `json::render_jsonb` (jsonb → orjson, `ryu` floats), `registry.rs` (verbose names, generated), `views/common.rs`.
- Next, `core/brands` needs generic django-filter field types (`UUIDFilter`, `ModelChoiceFilter`, `ModelMultipleChoiceFilter`, whose `frozenset` validation order is nondeterministic upstream), m2m search via `EXISTS` with `distinct`, and the `attributes` jsonb. `core/tokens` and every endpoint embedding `user_obj` wait for a `UserSerializer` port: its `avatar` resolves the tenant's avatar providers, and gravatar is a cached outbound HTTP check.

## Batch 15 — 2026-10-31

- **M7 part 1**: new crate `rust/crates/ak-api` (DRF/Django read pipeline: admission and declines, content negotiation, token authentication, `ObjectPermissions`, Enterprise-search backend order with DRF `SearchFilter` fallback, `ObjectFilter`, django-filter primitives, ordering, `AutocompletePagination`, Python parsing semantics), wired in `src/server/core.rs` `read_api` with routes registered in `compat.rs`.
- `GET /api/v3/rbac/roles/` and `/{pk}/` are verified: `tests/api/run.sh` shows **1 870/1 870 equal** and 1 831 Rust-served. Found while doing it: Enterprise search reorders the backends and adds `autocomplete`; django-filter's `NumberFilter` caps at the float `1e50`; `NullBooleanSelect` ignores `1`; an invalid `groups` UUID is Django's own 500.
- **Owner decision needed (R2)**: the `autocomplete` of `core/users`, `core/groups` and `events/events` comes from Enterprise code.

### Exact next action
M7 continues with the endpoints not touched by R2: `rbac/permissions` (Django-identical SQL, because permission names repeat and tie order is observable), `rbac/initial_permissions`, `core/tokens`, `core/brands`, `core/applications`, then `crypto/certificatekeypairs` and the `events` viewsets other than `events/events`. Each needs its serializer port and a case list in `tests/api/api_diff.py`.

## Batch 14 — 2026-10-31

- **M6 done**: new crate `rust/crates/ak-rbac`, which ports authentik's role-based permissions through the `ak-guardian` fork. It covers `has_perm`/`has_perms`, `get_objects_for_user`, `ObjectFilter`, DRF `ObjectPermissions` and `permission_required`.
- `tests/rbac/run.sh` runs the model fixture plus `tests/rbac/populate.py` (roles, group hierarchy, superuser groups, object permissions on two rows of every model). Its 38k decisions for 14 subjects are identical to Django's (`rbac_decide.py`).
- Behaviour reproduced:
  - guardian counts duplicate grants;
  - inactive superusers see every object;
  - inactive users still get object rows from `get_objects_for_user`;
  - text-pk models raise `ProgrammingError`, and uncastable `object_pk` raises `DataError`;
  - service accounts get empty lists instead of 403.
- Lint/tests clean for ak-rbac; stacks torn down. A full run takes about 5 minutes, mostly in Django's side.

### Exact next action
M7: read-only API endpoints (`core`, `rbac`, `crypto`, `events` list/retrieve) in the Rust server. The request pipeline combines `ak-auth` (identity, CSRF, cookies) and `ak-rbac` (permissions, with `get_objects_for_user` as a SQL filter). Responses must match DRF's serializers, filtering, ordering, search and pagination. Check them per operation against the reference over HTTP, including 401/403/404.

## Batch 13 — 2026-10-31

- **M5 done.** New crate `rust/crates/ak-geoip`: a MaxMind reader plus `geoip2` models; `tests/geoip/run.sh` shows 4,328 addresses identical on the image's GeoLite2 databases. New `ak-auth` modules:
  - `client_ip` (with the outpost override);
  - `binding` (bound sessions);
  - `csrf` (Django and DRF);
  - `cookie` (Morsel rendering, session/CSRF `process_response`, JWT encoding);
  - `url` (CPython `urlsplit`/`quote`, Django URI helpers, the login redirect).
- `session::resolve` now applies bindings and returns the session state the response needs.
- `tests/auth/run.sh` adds:
  - bound real sessions requested from other IPs: 81 cookies plus 75 response cookies identical;
  - `web_decide.py`: CSRF, tokens, cookies, `process_response`, `is_secure`, redirects, 1,613 binding rechecks, 77 client IPs, all identical;
  - 13 HTTP answers on the wire reproduced;
  - 455 CPython `urlsplit` vectors.
- Found on the way: the flow executor does not enforce CSRF (a view-level fact for M9), and Python's cookie quoting escapes `;` and `,`.
- Lint/tests: ak-auth, ak-geoip, ak-pickle, ak-passwords and ak-models pass clippy and their tests. A workspace-wide build on macOS still stops at `aws-lc-fips-sys` (known). Stacks are torn down.

### Exact next action
M6: RBAC + guardian permissions. Port `authentik.rbac` (roles, `ObjectPermissions`, `InitialPermissionsMiddleware`) and django-guardian's object permissions on top of `ak-models`. Then a permission-matrix differential for all models × roles, using the same pattern: Django decides in a rolled-back transaction, and the Rust test compares.

## Batch 12 — 2026-10-31

- **M5 part 2, sessions**: `ak_auth::session::resolve` (PyJWT cookie decode with CPython's base64/JSON/`int()` semantics in `python.rs`, session store, `AuthenticatedSession`, inactive logout, impersonation) plus the new crate `rust/crates/ak-pickle` (safe pickle reader, 39 CPython vectors).
- `tests/auth/run.sh` now also logs in over HTTP (`sessions.py`), deactivates/expires in SQL and records Django's middleware decisions (`session_decide.py`): 54 cookies and 33 session-pickle keys identical. Found and fixed on real data: `QueryDict` (dict subclass via `__setitem__`) and `SimpleLazyObject` in session pickles.
- CPython vectors (`tests/auth/gen_python_vectors.py`) must be generated inside the image: the JSON recursion limit is stack-dependent. `run.sh` needs `~/.cargo/bin` on PATH.

### Exact next action
M5 part 2b: CSRF (`CsrfViewMiddleware`: `authentik_csrf` cookie, `X-authentik-CSRF` header, masked tokens, origin/referer checks) and `BoundSessionMiddleware`'s network/GeoIP binding checks (ASN/GeoIP readers), with response cookie setting; differential like `tests/auth/run.sh`.

## Batch 11 — 2026-10-31

- **M5 part 1, request identity**: new crate `rust/crates/ak-auth` (host validation, brand, tenant, bearer token auth) using Django's own SQL. `tests/auth/run.sh`: 25 hosts and 34 Authorization headers decide identically to Django, covering every outcome path.
- Deferred to M8 and recorded in the report: the writes Django does while authenticating (expired-token deletion with cascade and audit event; outpost user creation).
- All crates clippy-clean; stacks torn down (`docker compose down` needs `PG_PASS`/`SNAPSHOT_DIR`/`WEB_PATH`).

### Exact next action
M5 part 2: sessions. Port authentik's session store (`authentik.core.sessions`: session key cookie, `Session.session_data` encoding, expiry), `AuthenticatedSession`, `BoundSessionMiddleware`, CSRF (`CsrfViewMiddleware`: cookie and masked token), impersonation, logout and concurrent login. Then the cookie/session differential with expiry, logout and concurrent login.

## Batch 10 — 2026-10-31

- **M4 done (storage layer)**: `rust/crates/ak-models`, generated by `scripts/gen_models.py` from the schema snapshot (80 row types, exact column types, jsonb as `RawValue`), with generic fetch/insert/update and multi-table-inheritance resolution.
- `tests/models/run.sh`: Django populates a snapshot with every model type → 282 rows in 80 tables decode and round-trip byte-equal (update and delete/re-insert, FKs checked, seeded difference detected); subclass resolution matches Django for all 79 rows, including an Enterprise provider.
- Teardown note: `docker compose -p ak-diff … down` needs `PG_PASS` and `SNAPSHOT_DIR` set, or it fails silently with output discarded; ad-hoc teardowns had been leaving stacks up.

### Exact next action
M5: sessions and authentication middleware (session cookie, token auth, CSRF, tenant/brand resolution) on top of `ak-models`, with a cookie/session differential including expiry, logout and concurrent login.

## Batch 9 — 2026-10-31

- **Owner decisions recorded** (`docs/MIGRATION_PLAN.md` R2, R5, M18–M20; memory): the embedded outpost reports Go's hello values; Enterprise is kept separate (17 rows "Excluded (separate)", matrix regenerated); product name **Gapura** with logo, wordmark and favicon in `branding/`; source github.com/kakushindev/auth-rust, image `ghcr.io/kakushindev/auth-rust:main-<n>`.
- **Outpost hello**: Django's stored `OutpostState` is identical to the reference. HTTP 504/0 different, forwarded 21/0, outpost requests identical.
- M2 is now done with no open owner decisions; the only remaining open item is the approximate `%q` for non-ASCII format characters.

### Exact next action
M4: `ak-models` read models (User, Group, Application, Provider/Source multi-table inheritance, Token, Brand, Tenant). Every row of a populated reference DB must decode, and round-trip writes must leave rows byte-equal.

## Batch 8 — 2026-10-31

- **Forwarded-header differential observed in Django's request log** (`forwarded.py`, run by `run.sh`): 21/21 identical with the harness host trusted and untrusted (`TRUSTED_CIDRS=127.0.0.1/32`); the full HTTP harness is also 0 different in untrusted mode.
- **502s** carry Go's transport error and JSON escaping (`backend_down.sh`: identical). **gunicorn** launches exactly as gounicorn does (`authentik-core.sock`, `--pid` file).
- **Embedded outpost** talks to core over TCP at `http://<listen.http><web.path>` like Go (API, websocket, backchannel), fetches root config, and sends Go's websocket headers. Django-side requests identical (`outpost_requests.py`), also under `web.path`.
- **M2 is done** apart from the owner decision on the outpost hello fields. All differentials: 0 different. Clippy clean; 110 unit tests pass (+1 needing PostgreSQL).

### Exact next action
M4: `ak-models` read models for User, Group, Application, Provider/Source (multi-table inheritance), Token, Brand and Tenant. Each must decode every row of the populated reference DB, and round-trip writes must leave rows byte-equal (acceptance in `docs/MIGRATION_PLAN.md`). Owner decisions pending: outpost hello fields; R2 Enterprise; the M18 name/logo files; the M19 registry org.

## Batch 7 — 2026-10-30

- **Brand TLS (:9443)** ported from Go `brand_tls`/`web_tls.go`/`CryptoStore`: per-ClientHello config (`ak-axum` `LazyTlsAcceptor`), Go's brand selection quirks, `RequestClientCert`, the GOFIPS TLS surface with Go's cipher/signature order and tickets, and Go's fallback certificate. `tests/differential/tls/brands.sh`: reference and candidate identical (11 SNIs plus the full TLS probe).
- **Non-default `web.path`**: `/` redirect, NotFound outside the prefix, prefixed health probe, ping only at the default path. `WEB_PATH=/authentik/ tests/differential/http/run.sh`: 534 cases, 0 different.
- Default HTTP differential 504/0 different, metrics differential 0 differences, schema guard clean, clippy clean (core and core+proxy). The healthcheck test no longer mutates `TMPDIR`, which had broken temp-dir tests under plain `cargo test`.
- Production note: apps.mysoc.id terminates TLS at HAProxy and proxies to :9000, so :9443 is not in its live path.

### Exact next action
M2 remainder: the embedded outpost's transport (Go: TCP to `listen.http`; Rust: the unix socket) and its hello fields (owner decision pending), Go's exact 502 text, and untrusted-proxy header paths beyond unit tests. Then start M4 (`ak-models` read models).

## Batch 6 — 2026-10-30

- **Plan**: owner decisions recorded as R5 and milestones M18 (rebrand: name and logo), M19 (CI/CD) and M20 (auto-deploy to apps.mysoc.id via Flux image automation in omb-ipb-si/infrastructure), all after the 100 % Rust rewrite (M17). Still owed by the owner: the new name, logo files, and the registry org/image.
- **Health checks**: ported Go's `healthcheck` (server: HEAD over TCP; worker: PID-file signal 0). Upstream Rust's worker check needed the server socket, which would have restart-looped every production worker pod. Exit codes match the reference in 4/4 container cases.
- **Metrics :9300**: `/metrics` only, Go-rendered registry plus process/promhttp collectors, then Django's metrics fetched with Go's key file. Also writes the IPC key and fixes the request-duration observation scope and outpost gauge labels. Metrics differential `tests/differential/metrics/compare.py`: 0 differences over 47 families (`go_*` runtime families excluded).
- HTTP differential 504 cases: 496 equal / 8 nondeterministic / 0 different; schema guard clean; clippy clean (core and core+proxy).

### Exact next action
M2 remainder in `docs/COMPATIBILITY_REPORT.md`: brand TLS (SQL against the 2026.2.7 schema), then non-default `web.path`. Then start M4 (`ak-models` read models).

## Batch 5 — 2026-10-30

- **Listen addresses**: scalar (2026.2.7) or list config. Entries resolve like Go's `net.Listen` and bind like `favoriteAddrFamily` (a wildcard is `[::]` dual-stack). Accepted sockets get Go's `TCP_NODELAY`/keep-alive. Defaults are 2026.2.7's. Go differential `tests/differential/listen/run.sh`: 32/32 match.
- **Websocket regression from batch 4 fixed**: hop-by-hop stripping removed `Upgrade`, so every handshake reached Django as a plain GET (the embedded outpost's `HTTP error: 200 OK`; `/ws/client/` too). Ported `ReverseProxy`'s upgrade path as a byte splice. The embedded outpost now connects.
- HTTP differential (now with 11 upgrade cases): 504 cases, 496 equal / 8 nondeterministic / **0 different**; schema guard clean. Clippy clean.
- Upstream `ak-common`/`authentik` tests need nextest (one process per test) and a live PostgreSQL. Under plain `cargo test`, the env/tracing tests race, and the `db::`/session tests fail without a database. Each passes alone.

### Exact next action
Continue the M2 open items in `docs/COMPATIBILITY_REPORT.md`: `healthcheck worker` semantics and metrics on :9300 next. Owner decision needed: what the Rust embedded outpost reports for `golangVersion`, `openssl*` and `fipsEnabled` in its hello.

## Batch 4 — 2026-10-30

- Go front-server parity layer (`rust/src/server/go_compat/`): HTTP differential 484 equal / 9 nondeterministic / **0 different**; clippy clean; 9 parity unit tests.
- Fast loop: `scripts/rust-check.sh` (clippy/test in the exact build image). Format with `cargo +nightly fmt -p authentik -- --config-path rust/.cargo/rustfmt.toml`.
- Next: the M2 open items in `docs/COMPATIBILITY_REPORT.md`, starting with config listen-address compatibility and the embedded outpost websocket.

## Batch 3 — 2026-10-30

- **Re-pinned to authentik 2026.2.7** (`0936c5b0`), which production apps.mysoc.id runs. The reference stack was recreated, and every baseline re-extracted: schema fingerprint `a30d1060…`, 692 migrations, 1 113 API operations, 215 models, 66 actors.
- Password hashers re-verified at 2026.2.7 (152/65/31 + stored row): pass.
- 2026.2.7 has no upstream Rust; its front server is Go. Our Rust server (from 2026.8.5) now replaces the Go binary in the candidate image. Fixed: bare invocation means `server`; the version is reported as 2026.2.7.
- HTTP differential vs the Go server: all 440 cases differ, through 6 systematic front-server differences listed in `docs/COMPATIBILITY_REPORT.md`. The schema guard is clean on all databases.

### Exact next action
Fix differences 1→6 in `docs/COMPATIBILITY_REPORT.md` in order (Server header, gzip + Vary, health routing, robots.txt, static 404, Content-Length), porting from `internal/web/*.go` at 2026.2.7. Rerun `tests/differential/http/run.sh` after each, then do config listen-address compatibility.

## Batch 2 — 2026-10-30

- Decision R1: full Rust, no embedded CPython; expressions need a Rust Python-subset engine (M9b).
- Upstream Rust server vendored into `rust/` (byte-identical except the compat seam); our crates moved onto upstream's pinned workspace deps, with `ring` removed per upstream's FIPS `deny.toml`. Upstream lockfile versions are unchanged.
- Candidate image `candidate/Dockerfile` builds; 3-stack HTTP differential: 461 equal / 9 nondeterministic / 0 different; schema guard clean on all DBs.
- Not full Rust: Django still serves every request (see `docs/COMPATIBILITY_REPORT.md`).
- Deployment to apps.mysoc.id NOT done: production runs authentik **2026.2.7**, while this project targets 2026.8.5.


## Batch 1 — 2026-10-30

### Completed (all verified by commands that ran in this batch)

- Pinned upstream `version/2026.8.5` = `4ec0d19b98da3c329781894cd550da95d3033954` (`UPSTREAM.lock`, `scripts/bootstrap-upstream.sh`).
- Reference stack running from `reference/compose.yml` (authentik 2026.8.5 + PG 16, localhost-only ports 19000/19443/15432). It migrated cleanly: 777 migrations.
- Baselines: `baseline/schema/` (pg_dump, migration list, canonical JSON snapshot `8afc1fc8…`), `baseline/api/openapi.yml`, `baseline/inventory/` (live Django registry, OpenAPI operations, Go components).
- Audit docs `docs/*.md` (10 required documents) + generated `docs/FEATURE_MATRIX.md`.
- Rust workspace `rust/` (toolchain 1.97.1):
  - `ak-passwords`: verified equivalent to Django 5.2.17 hashers (see `docs/COMPATIBILITY_REPORT.md`).
  - `ak-schema-guard`: snapshot/verify/diff, verified against a restored copy and injected drift.
- `cargo test --workspace` 17 passed; `cargo clippy --workspace --all-targets` 0 warnings; `cargo fmt --check` clean.

### Blockers (need the project owner)

- R1 Python expressions: keep embedded CPython as the sandbox, or not? (`docs/MIGRATION_PLAN.md`)
- R2 Enterprise license: confirm subscription/agreement, or exclude EE.

### Exact next action (M2)

1. Vendor `upstream/src/` (MIT, keep attribution in `NOTICE.md`) into `rust/apps/server`, using `packages/ak-common` and `ak-axum` via path dependencies on `../upstream/packages/*`.
2. Insert an (initially empty) compat router before `fallback(forward_request)` in the vendored `core.rs`.
3. Build a candidate image from the upstream Dockerfile with our binary swapped in, and run it beside the reference on a snapshot copy.
4. Start M3: HTTP differential harness. Its first run must show 0 differences, since everything still falls back to Django, and must detect a seeded difference.

### How to resume

```bash
./scripts/bootstrap-upstream.sh
docker compose -f reference/compose.yml --env-file reference/.env up -d   # .env is local-only; recreate with fresh random values if missing
./tests/differential/passwords/run.sh
```
