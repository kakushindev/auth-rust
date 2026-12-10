<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/gapura-logo-on-dark.svg">
    <img src="branding/gapura-logo.svg" alt="Gapura" width="320">
  </picture>
</p>

<p align="center">
  <strong>A fast, memory-safe identity server, written in Rust and compatible with authentik.</strong>
</p>

<p align="center">
  <a href="https://github.com/kakushindev/auth-rust/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/kakushindev/auth-rust/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/kakushindev/auth-rust/releases"><img alt="Release" src="https://img.shields.io/github/v/release/kakushindev/auth-rust?label=release&sort=semver"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://github.com/kakushindev/auth-rust/pkgs/container/gapura"><img alt="Image" src="https://img.shields.io/badge/image-ghcr.io%2Fkakushindev%2Fgapura-2b3137"></a>
  <img alt="authentik compatibility" src="https://img.shields.io/badge/authentik-2026.2.7-fd4b2d">
</p>

---

**Gapura** is an open-source identity provider (SSO, OAuth2 / OpenID Connect,
flows, users, groups and RBAC) being rewritten in Rust as a drop-in replacement
for [authentik](https://github.com/goauthentik/authentik). It runs on the same
PostgreSQL database, speaks the same API and protocols, and serves the same
web interface, so an existing authentik installation can switch to it, and
back, by changing a container image.

A *gapura* is the traditional Indonesian gateway every visitor passes
through. An identity provider is that gate for every user before they reach
their applications.

## Why Gapura

- **Fast.** Under a load that saturates the Django implementation, native
  endpoints answer 14 to 238 times faster at the median
  ([benchmark and its limits](#performance)).
- **Drop-in.** Same schema, API, sessions, cache entries and task queue as
  authentik 2026.2.7. No migration, no data conversion, instant rollback.
- **Proven, not assumed.** A route is served by Rust only after a
  differential test shows its responses *and* its database effects are
  identical to authentik's. Everything else is forwarded to authentik's own
  code inside the same container.
- **Incremental.** Each native path can be switched off at runtime, without a
  redeploy.
- **Open source** under the [MIT license](LICENSE).

## How it works

```mermaid
flowchart LR
    client([Browser / app]) --> gapura

    subgraph container[Gapura container]
        gapura[Gapura server<br/>Rust]
        django[authentik core<br/>Django]
    end

    gapura -- verified native routes --> pg[(PostgreSQL<br/>authentik 2026.2.7 schema)]
    gapura -- everything else --> django
    django --> pg

    subgraph workers[Workers]
        pyworker[Python worker]
        rsworker[Gapura native worker<br/>optional]
    end

    pyworker --> pg
    rsworker --> pg
```

The Gapura image is the official `ghcr.io/goauthentik/server:2026.2.7` image
with its front server (`/bin/authentik`) replaced by the Gapura binary. The
Rust server terminates HTTP, serves static files and answers the native
routes directly. It forwards every other request to Django, exactly as
authentik's own front server does. Because rows, sessions and cache entries
stay in Django's formats, Gapura and stock authentik replicas can serve the
same database side by side.

## Status

Gapura is **0.x**: production-ready as a canary next to stock authentik, not
yet a full replacement. The rewrite is tracked in the
[migration plan](docs/MIGRATION_PLAN.md) and the
[feature matrix](docs/FEATURE_MATRIX.md).

| Area | Native in Rust | Forwarded to authentik |
| --- | --- | --- |
| HTTP front server | ✅ complete (Go-compatible behaviour) | |
| Core read API | applications, brands, groups, users, tokens, certificates, events, notifications, flows, RBAC | other endpoints |
| Writes | API-token requests for tokens, users (create, update), groups, brands, certificates, entitlements, notification rules and transports, RBAC roles and initial permissions; notification state | writes with a browser session, other writes |
| OAuth2 / OIDC | discovery, JWKS, token, userinfo, introspection, revocation, silent authorize | interactive consent |
| Flows | the default login (identification, password, MFA check for users without devices, login) and logout | recovery, enrollment, MFA challenges, sources, customized flows |
| Worker | ported actors (optional native worker) | all other tasks |
| Outposts, LDAP, SAML, SCIM, RADIUS | | ✅ |
| Enterprise features | out of scope | |

## Quick start

### Docker

Gapura replaces the authentik server image. Use authentik's
[Docker Compose setup](https://docs.goauthentik.io/install-config/install/docker-compose)
at version 2026.2.7 and change the **server** image:

```yaml
services:
  server:
    image: ghcr.io/kakushindev/gapura:0.1.0
    command: server
    # everything else unchanged
  worker:
    image: ghcr.io/goauthentik/server:2026.2.7
    command: worker
```

### Kubernetes (authentik Helm chart)

```yaml
server:
  image:
    repository: ghcr.io/kakushindev/gapura
    tag: "0.1.0"
global:
  image:
    tag: "2026.2.7"   # the worker stays on stock authentik
```

The database must be on the authentik 2026.2.7 schema. Gapura adds no
migrations; keep `AUTHENTIK_SKIP_MIGRATIONS=true` on Gapura replicas when the
schema is managed elsewhere.

### Images

| Tag | Meaning |
| --- | --- |
| `X.Y.Z` | a release (recommended) |
| `X.Y` | the latest patch of a minor release |
| `latest` | the latest release |
| `main-<n>`, `sha-<commit>` | development builds from `main` |

Images are `linux/amd64`.

## Configuration

Gapura reads authentik's configuration (`AUTHENTIK_*` environment variables
and `/etc/authentik/config.yml`) unchanged. It adds:

| Variable | Effect |
| --- | --- |
| `AUTHENTIK_RS_API=off` | Forward every request to Django; Gapura then behaves like the stock front server. |
| `AUTHENTIK_RS_API_DISABLE=/prefix/,…` | Forward requests under these path prefixes, e.g. `/application/o/authorize/`. |
| `AUTHENTIK_RS_WORKER_ACTORS=a,b` | Restrict the native worker (`/bin/authentik native-worker`) to these actors. |

Metrics on `:9300/metrics` add `authentik_rs_api_served_total{route}` and
`authentik_rs_api_declined_total{reason}` to authentik's own metrics.

See the [canary runbook](docs/CANARY.md) for rollout, monitoring and rollback.

## Performance

Release build, one host, k6 with 16 virtual users for 20 s per endpoint,
compared with the stock authentik 2026.2.7 image under the same load:

| Endpoint | authentik p50 | Gapura p50 | authentik req/s | Gapura req/s |
| --- | ---: | ---: | ---: | ---: |
| OIDC discovery | 2,525 ms | 10.6 ms | 1 | 214 |
| `GET /api/v3/root/config/` | 140 ms | 7.8 ms | 16 | 269 |
| `GET /api/v3/core/brands/current/` | 157 ms | 9.5 ms | 14 | 236 |
| `GET /api/v3/core/users/me/` | 218 ms | 15.5 ms | 11 | 146 |
| `GET /api/v3/core/applications/` | 996 ms | 20.4 ms | 2 | 112 |
| `GET /api/v3/admin/version/` (forwarded) | 841 ms | 960 ms | 3 | 2 |

The Django numbers include queueing: 16 users share the stock image's two
gunicorn workers, so they show behaviour at saturation, not the time of one
request on an idle server. More workers narrow the gap.

Peak memory was the same (740 MiB authentik, 736 MiB Gapura). Reproduce with
[`scripts/bench-hybrid.sh`](scripts/bench-hybrid.sh).

## Compatibility testing

Correctness is established by differential testing, not by reading code:

1. Three stacks start from one database snapshot: two stock authentik
   processes and one Gapura.
2. Every case runs on all three. Responses and the resulting database rows
   are compared. A difference that also appears between the two stock
   stacks is classed as nondeterministic, anything else fails the gate.
3. Suites cover the read API (18,000+ cases), writes, the flow executor,
   OAuth2 authorization, cache invalidation and the worker (6,600+ tasks).

Reviewed, intentional differences are listed in
[COMPATIBILITY_REPORT.md](docs/COMPATIBILITY_REPORT.md). The main one:
authorization codes and refresh tokens are consumed under a lock, so parallel
requests with one grant get one token set, where authentik issues one each.

The latest full gate is recorded in [gate/passed.json](gate/passed.json):
0 unexplained differences across every suite. Details are in
[TEST_STRATEGY.md](docs/TEST_STRATEGY.md) and [CHECKPOINT.md](CHECKPOINT.md).

## Development

Requirements: Docker, and a Rust toolchain for host-side checks of the pure
crates.

```bash
# Build the toolchain image (the reference image's Python and the FIPS crypto toolchain)
docker build -f candidate/Dockerfile --target rust-toolchain -t authentik-rs-toolchain:2026.2.7 rust

# Lint and test inside it
docker run --rm -v "$PWD/rust:/build" -w /build --entrypoint cargo authentik-rs-toolchain:2026.2.7 \
  clippy -p authentik --no-default-features --features core --all-targets -- -D warnings

# Build the image
docker build -f candidate/Dockerfile -t gapura:dev rust

# Run the full differential gate (needs the reference stack, see reference/)
scripts/full-gate.sh rust/target/m8-jobs/my-run
```

| Path | Content |
| --- | --- |
| `rust/` | Cargo workspace: the server (`src/`) and crates (`ak-api`, `ak-auth`, `ak-worker`, `ak-pickle`, …) |
| `candidate/` | Image build |
| `tests/` | Differential suites and benchmarks |
| `reference/` | Compose file for the stock authentik reference stack |
| `baseline/` | Schema, API and inventory baselines from the reference |
| `docs/` | Architecture, contracts, migration plan, runbooks |
| `branding/` | Logo, mark and favicon |

## Contributing

Issues and pull requests are welcome. A change that adds or alters a native
route must come with differential cases, and the full gate must pass before
merge. Releases follow [RELEASING.md](docs/RELEASING.md); changes are listed
in the [changelog](CHANGELOG.md).

## Security

Please do not open public issues for vulnerabilities. Report them privately
through [GitHub security advisories](https://github.com/kakushindev/auth-rust/security/advisories/new).
Gapura's security invariants are documented in
[SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md).

## License

Gapura is released under the [MIT License](LICENSE).

Gapura is derived from [authentik](https://github.com/goauthentik/authentik)
(MIT, © Jens Langhammer). The container image is built on the official
authentik image, whose contents keep their own licenses, including the
authentik Enterprise license for its `enterprise` directories. Gapura does not
port, modify or enable Enterprise features. See [NOTICE.md](NOTICE.md) for
provenance.

Gapura is an independent project and is not affiliated with or endorsed by
Authentik Security Inc. "authentik" is used only to describe compatibility.
