# Changelog

All notable changes to Gapura are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Every release states the authentik
version it is compatible with; the database schema is that version's.

## [Unreleased]

### Added

- A wrong password is answered natively: the `login_failed` event, the
  reputation and the challenge with its error. The attempt that reaches the
  stage's limit is still denied by Django.

## [0.1.1] - 2026-12-10

Compatible with **authentik 2026.2.7**. Recommended for every 0.1.0
installation: 0.1.0 can answer 503 to a login while Django is slow.

### Fixed

- A login step no longer answers 503 when Django is slow or a lock is busy:
  the step is rolled back and Django serves the request. Only a commit whose
  outcome is unknown still answers 503, because it must not run twice.
- Logins, logouts and authorizations are served natively in more real cases:
  clients with GeoIP data, browsers that carry the known-device and CSRF
  cookies of an earlier login, and planner caches that are warm, including
  entries Django wrote.

### Added

- PKCE (`code_challenge`, `S256` and `plain`) on the native `authorize`.
- Language negotiation like Django's: requests that resolve to Indonesian are
  served natively, with their translated error messages left to Django, and
  an unsupported or lower-priority language no longer forces the fallback.
- Release tags are published only for code the full differential gate passed
  (`gate/passed.json`).

### Changed

- Documented since 0.1.0: authorization codes and refresh tokens are consumed
  under a lock. Parallel requests with one grant get one token set, where
  authentik issues one to each (RFC 6749 §4.1.2).

## [0.1.0] - 2026-12-10

First public release: the hybrid server that goes to production as a canary
next to stock authentik. Compatible with **authentik 2026.2.7** (same
PostgreSQL schema, API, sessions and cache formats, no migrations).

### Added

- Rust front server replacing authentik's Go server, with Go-compatible
  HTTP behaviour (compression, proxy headers, static files, listen addresses).
- Native Rust handling, proven equal to Django by the differential gate, for:
  - read API: applications (list and `check_access`), brands (incl.
    `current`), groups, users (incl. `me`), tokens, certificate key pairs,
    events, notifications and transports, flows, RBAC roles and permissions,
    notification property mappings, `root/config`;
  - token writes and `notifications/mark_all_seen`;
  - OAuth2/OIDC: discovery, JWKS, token, userinfo, introspection,
    revocation, and the silent `authorize` path;
  - the flow executor for the ported stages, flow cache invalidation and
    session logout.
- `authentik native-worker`: an optional Rust worker for the ported actors,
  sharing the Postgres task queue with the Python worker.
- Runtime switches `AUTHENTIK_RS_API=off`, `AUTHENTIK_RS_API_DISABLE` and
  `AUTHENTIK_RS_WORKER_ACTORS`, and the metrics
  `authentik_rs_api_served_total{route}` and
  `authentik_rs_api_declined_total{reason}`.
- CI: fmt, Clippy, unit tests, and images at `ghcr.io/kakushindev/gapura`.

### Fixed

- Pickled cache entries with reference cycles (Django's `app_access` cache)
  are freed after use; before, the server grew without bound under
  `GET /api/v3/core/applications/`.

### Performance

Release build on one host, k6 with 16 virtual users per endpoint, against the
stock 2026.2.7 image: median latency 14 to 238 times lower and throughput 13
to 214 times higher on the native endpoints; forwarded endpoints unchanged;
peak memory equal (736 MiB vs 740 MiB).

[Unreleased]: https://github.com/kakushindev/auth-rust/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/kakushindev/auth-rust/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kakushindev/auth-rust/releases/tag/v0.1.0
