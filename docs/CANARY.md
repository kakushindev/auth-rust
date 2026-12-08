# Hybrid canary runbook (R6)

The hybrid image is the stock authentik 2026.2.7 image with `/bin/authentik`
replaced by the Rust front server. The Rust server answers the request paths
whose output and database effects were proven equal to Django's in the
differential gates. Every other request goes to Django in the same container,
as it already does behind the stock front server. Rows, sessions and cache
entries stay in Django's formats, so both images can run against the same
database at the same time, and switching back is an image change.

Image: `ghcr.io/kakushindev/auth-rust:main-<n>` (also `sha-<commit>`), built by
`.github/workflows/hybrid-image.yml` on every push to `main` after fmt, Clippy
and the unit tests pass.

## Before an image goes out

1. The full differential gate passes on the commit:
   `API_SUITES="reads writes executor invalidation authorize worker" EXECUTOR_REQUIRE_RUST=1 INVALIDATION_REQUIRE_RUST=1 AUTHORIZE_REQUIRE_RUST=1 WORKER_REQUIRE_RUST=1 tests/api/run.sh`,
   then `EXECUTOR_IDENTIFICATION=1 API_SUITES=executor tests/api/run.sh`.
   CI does not run it yet, because it needs the reference snapshot.
2. The benchmark (`scripts/bench-hybrid.sh`) shows no endpoint slower than
   the stock image beyond noise.
3. The database runs the schema of 2026.2.7. The hybrid adds no migration,
   and production keeps `AUTHENTIK_SKIP_MIGRATIONS=true`.

## Switches

All three are environment variables on the server container. Changing one
takes a rollout restart, not a new image.

| Variable | Effect |
| --- | --- |
| `AUTHENTIK_RS_API=off` | Every request goes to Django. The Rust process is then only the front server, like the stock image's. |
| `AUTHENTIK_RS_API_DISABLE=/prefix/,/other/` | Requests whose decoded path starts with one of the prefixes go to Django, for example `/api/v3/flows/executor/,/application/o/authorize/`. |
| `AUTHENTIK_RS_WORKER_ACTORS=a,b` | On the native worker, restricts it to these ported actors. |

The native worker is optional. Without it, the Python worker runs every
actor as in the stock image. To enable it, add a second worker deployment
(or a container in the worker pod) running `/bin/authentik native-worker`
with the worker's environment. Both workers share the Postgres queue, and
the Python worker still takes everything the native worker declines.

## Metrics

The server's metrics endpoint (`:9300/metrics`) adds two counters:

- `authentik_rs_api_served_total{route}`: requests answered in Rust.
- `authentik_rs_api_declined_total{reason}`: requests a native route
  inspected and forwarded to Django, labelled with why.

Watch the served share per route, the 5xx rate of the server (against the
stock image's baseline), and the top decline reasons. A decline is correct
behaviour, but a frequent, expensive one is worth porting next.

## Rollout

1. Staging, or production with the hybrid image on one replica next to stock
   replicas. Both read and write the same database.
2. A rollback drill: set the image back to `ghcr.io/goauthentik/server:2026.2.7`,
   check that login, token refresh and the admin UI still work with the
   sessions the hybrid created, then roll forward again.
3. All replicas. Keep the stock tag recorded next to the HelmRelease for a
   one-line rollback.

## Rollback

- A misbehaving route: add it to `AUTHENTIK_RS_API_DISABLE` and restart.
- Anything else: `AUTHENTIK_RS_API=off`, or set the image back to the stock
  2026.2.7 tag. The data needs no change in either direction.
