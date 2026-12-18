# B. Login stages (P3, M9, M10, M11)

Earlier batches: `CHECKPOINT.md` Batches 58–60.

## Batch 61: an application's login, mixed pods, cold-cache authorize (2026-12-10 … 12-17)

- `views/flow_session.rs` (`Origin`): every login step reads the session
  whoever wrote it, Django or Gapura, and continues it when its plan and
  history have today's values (`flow_plan::same_values`, `_state` and the
  stored query ignored). The application `PolicyAccessView` put in the plan
  context is carried (its cached relations dropped); such a session keeps
  no history, and neither does its login session. The wrapped query may
  hold any key but `flow_token`.
- The identification GET of a session that already holds its plan
  (`flow_executor::resumed_get`): an application's login, or a reload. It
  adds `application_pre` and `application_pre_launch`
  (`core_applications::launch_url`).
- The password GET keeps an earlier GET's initial score (a reload).
- `authorize`: a session without history; a cold planner cache when the
  authorization flow has no bindings, with the plan published without its
  context (`FlowPlanner.plan` replaces a cached plan's context; the harness
  compares the cached plan only).
- `Vary` after the login GET is `Cookie, Accept-Language`, as Django's CSRF
  middleware writes it before `LocaleMiddleware`.
- Harness: `tests/executor/sso_login.py` (in `EXECUTOR_IDENTIFICATION=1`):
  an application's login from `authorize` to the code, on every step, with
  Django on even or odd steps (`Accept-Language: en-GB`), and a direct login
  with Django on even or odd steps. The authorize suite's cold case now
  requires Rust.
- Result before the `Vary` fix (`~/.cache/ak-reports/ident`): every route
  as expected, references equal; the only candidate difference was `Vary`
  on a Rust login GET. Full gate on the fixed tree: see `CHECKPOINT.md`.

## Batch 62: a TOTP device (2026-12-17)

- `views/flow_mfa.rs`: the authenticator validation stage for a user whose
  one device is a confirmed TOTP device, on a stage with the `totp` class
  and no `last_auth_threshold`. The GET stores the device challenge (the
  `ReturnDict` pickles as `dict(...)`; a later save pickles the plain dict,
  which `flow_plan::same_values` takes as equal) and answers it. The POST of
  a code verifies it as django-otp does (`ak_auth::otp`: HOTP-SHA1, `t0`,
  `step`, `tolerance`, `drift`, `last_t + 1`), saves the device (`last_t`,
  `drift`, throttle reset, `last_used`), writes `AuditMiddleware`'s
  `model_updated` (anonymous request, pending user from the plan), records
  the device in `auth_method_args["mfa_devices"]` and redirects. The login
  GET then continues that plan and records the device in the login event.
- Declined to Django: another device of any class, a throttled device, a
  code that is not plain digits, every wrong code, an MFA threshold.
- Harness: `tests/executor/mfa_login.py` (in `EXECUTOR_IDENTIFICATION=1`):
  a user and a TOTP device with a fixed key on every stack, a login all
  native and one with Django on odd steps; the code is sent mid-step so
  every stack matches at drift 0.

## Batch 63: recovery codes with TOTP (2026-12-17)

- The authenticator validation stage supports one confirmed static device,
  one confirmed TOTP device, or both. It checks static tokens first,
  consumes exactly the verified recovery code, and records the verified
  device when login completes. A TOTP success still records an earlier
  static failure. Active throttles and unsupported configurations use Django.
- `tests/executor/mfa_login.py` checks mixed-device recovery and TOTP logins
  against two Django references, along with the TOTP-only and alternating-pod
  scenarios. Baseline `99c543fb1d9f` matched state but missed the required
  Rust routes for mixed devices.
- Snapshot `f16833b541c26a6ef81710ec2072e591db704cd8` from `4003f9c`,
  job `recovery-mfa-f16833b541c2-083308`: build, 78 unit tests, strict Clippy,
  all four MFA differential cases, and three schema checks passed.
  Next in this stream: wrong code retry and interactive consent.

## Batch 64: retry a wrong MFA code (2026-12-17)

- On the default validation stage with retry enabled, a wrong code records
  each checked device's failure, emits the failed login event, deducts
  reputation twice as Django does, and keeps the session at the same
  challenge. Both Django references preserved the unused recovery tokens.
- `recovery-retry-red-d8f3f78fea2e` matched response and state and failed
  native route coverage. `recovery-mfa-retry-848f3ba0956a` passed build,
  unit tests, strict Clippy, the wrong-code differential and schema guards.
  The standard identification suite now includes the retry case.

## Batch 65: start explicit OAuth2 consent (2026-12-17)

- A signed-in user requesting `prompt=consent` on a warm empty authorization
  flow receives the flow-shell redirect from Rust. The session carries the
  one-time consent and OAuth fulfillment stages. Django renders the prompt
  and fulfills the authorization after approval. Both native authorize
  paths use the same HTTP(S) redirect validation.
- `recovery-followup-red-e954da17c6aa-083327` matched the Django responses
  but missed native routing for explicit consent. `recovery-consent-b43d7e21f5ef`
  passed build, unit tests, strict Clippy, all six authorize cases, and the
  schema guards on the combined runtime tree. The flows CI group now runs
  the explicit consent case.
- Integration job `recovery-combined-b43d7e21f5ef` covers login,
  invalidation, and authorization. Next in P3: the consent executor,
  WebAuthn, and non-expression policies. The first single-device WebAuthn
  challenge is in progress on `codex/p3-webauthn`.

## Batch 66: a known user's WebAuthn challenge (2026-12-17)

- The default authentication flow can serve the first WebAuthn validation
  challenge for one confirmed device without a device type. The RP ID uses
  the effective Host, and a database inventory check limits the native path
  to one device. The session carries the same challenge bytes Django expects.
  Django verifies the assertion and completes login through normal routing.
- `recovery-webauthn-red-4e38c0e04e94` matched both reference stacks but
  missed the required Rust challenge. The final snapshot
  `8c0b5bce41d7`, job `recovery-webauthn-joint-8c0b5bce41d7`, passed build,
  78 unit tests, strict Clippy, three schema guards and six MFA cases against
  two Django stacks. This includes a signed ES256 assertion, counter
  increment, device recording, a port-bearing forwarded Host, and
  regressions for successful and incorrect static/TOTP codes. The standard
  identification gate now includes WebAuthn.
- Next: WebAuthn assertion validation, the remaining consent executor stages
  and non-expression policies in P3.

## Batch 67: display the one-time OAuth consent challenge (2026-12-18)

- Rust renders the first challenge for an authenticated user with the
  two-stage explicit OAuth consent plan. It saves a fresh token and the
  wrapped query while preserving the existing bindings, session, and
  history. Django handles approval, subsequent challenge requests, and
  fulfillment. Other plans continue through Django.
- The baseline `recovery-consent-challenge-red-452e9cb0334a` matched
  both Django references and missed native challenge routing. Snapshot
  `6eae9fdd8392` passed build, unit tests, strict Clippy, all six
  authorize cases, and the schema guards. The flow gate requires native
  display and exercises the rest of the consent flow through code issuance.
- Combined verification with the WebAuthn and code MFA paths runs as
  `recovery-consent-integration-5b18264a8473`. Next open work in this
  stream includes consent approval, WebAuthn assertion validation, and
  application reputation policy evaluation.

## Batch 68: application reputation checks during authorization (2026-12-18)

- For an authenticated OAuth authorization request, Rust evaluates supported
  application reputation bindings against the current score and writes the
  result using the authenticated session's policy cache key. Django still
  renders denials and evaluates other dynamic bindings or policies with
  execution logging.
- `recovery-authorize-policy-red-79f0a5f6eedd` matched the two reference
  stacks and missed native routing when the policy granted authorization.
  `recovery-authorize-policy-5b8f43bbcbe0` passed build, unit tests, strict
  Clippy, six authorization cases, and the schema guards. The new case also
  verifies that changing the score replaces the cached grant with a denial
  and produces no additional code or authorization event.
- The standard flows gate includes the reputation and one-time consent
  cases. Joint validation is tracked by
  `recovery-authorize-policy-integration-f889c516778a`.

## Batch 69: approve the one-time OAuth consent challenge (2026-12-18)

- An authenticated request with valid CSRF and the token from the displayed
  challenge can approve the two-stage plan in Rust. The executor preserves
  the session, stores the previous plan in history when enabled, and advances
  to the existing Django OAuth fulfillment stage. Django handles other
  submissions and errors.
- The baseline `recovery-consent-approval-red-e42467aad27b` matched both
  Django references and missed native approval. It confirmed that omitting
  CSRF returns the executor's error challenge with the current consent
  stage intact. The same check and native approval passed on
  `recovery-consent-approval-1a8a857b453a`, with build, unit tests, strict
  Clippy, seven authorize cases and three schema guards. The standard flows
  gate now requires native approval for this fixture.

## Batch 70 — Verify a known user's WebAuthn assertion (2026-12-18)

- The default authentication flow verifies a signed ES256 assertion from
  the user's single supported security key. It checks the active challenge,
  origin, RP ID, signature and counter, then writes the device and advances
  the verified plan in the same transaction. Django completes login.
- The isolated baseline `recovery-webauthn-assertion-red-73379cd0cfa7`
  matched both references and missed native assertion routing. Snapshot
  `78485276eac3` passed after using PostgreSQL's stored microsecond timestamp
  in the Django model pickle. The identification gate requires the native
  assertion and checks the counter, session and login event.
- Mixed-device recovery in `recovery-p3-integration-92e9cbd2ac60` exposed
  two throttle fallbacks. A 350 ms Django throttle reply reproduced the
  fallback with the old 250 ms deadline. The one-second deadline preserves
  Django's 429 decision, with distinct labels for timeout, transport and
  unexpected backend status. The delayed-429 test passed on `ed2b140c6732`.

## Batch 71 — Issue the OAuth code after consent (2026-12-18)

- With a supported one-time consent plan and an authenticated session, Rust
  checks the approval history and original authorization parameters. It
  issues the authorization code, writes the authorization event, updates
  history and clears the completed plan in one transaction. Prior pickled
  session values are retained through their memo references.
- `recovery-consent-fulfillment-red-b11d620a9f72` matched both Django
  stacks and missed native code issuance. The combined snapshot
  `ed2b140c67321ecb7c85a74eca3bead734e9db55`, job
  `recovery-consent-fulfillment-ed2b140c6732`, passed build, unit tests,
  strict Clippy, the delayed-429 test, six MFA cases, logout, seven authorize
  cases and three schema guards. The required routes for consent display,
  approval and issuance all ran natively. Other consent plans and
  WebAuthn login completion remain open in P3.
