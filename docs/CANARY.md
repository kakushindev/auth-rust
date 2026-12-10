# Gapura canary runbook (R6)

The Gapura image is the stock authentik 2026.2.7 image with `/bin/authentik`
replaced by the Rust front server. The Rust server answers the request paths
whose output and database effects were proven equal to Django's in the
differential gates. Every other request goes to Django in the same container,
as it already does behind the stock front server. Rows, sessions and cache
entries stay in Django's formats, so both images can run against the same
database at the same time, and switching back is an image change.

Image: `ghcr.io/kakushindev/gapura`, built by `.github/workflows/ci.yml` after
fmt, Clippy and the unit tests pass: `main-<n>` for every push to `main`, and
`X.Y.Z` for every release tag (see [RELEASING.md](RELEASING.md)). The first
builds, before the rename, are `ghcr.io/kakushindev/auth-rust:main-<n>`.

## Before an image goes out

1. The full differential gate passes on the commit: `scripts/full-gate.sh <report-dir>`
   (reads and writes, the flow suites with every `*_REQUIRE_RUST=1`, the
   identification run, and the worker suite, each group on fresh stacks).
   CI does not run it, because it needs the reference snapshot, but it
   refuses a release tag unless `gate/passed.json` is for the tagged code.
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

## Production layout (apps.mysoc.id)

In `omb-ipb-si/infrastructure` (branch `master`, `apps/mysoc/authentik/`):

- `release.yaml`: the authentik Helm release, stock `ghcr.io/goauthentik/server:2026.2.7`
  for the server (2 to 8 replicas) and the worker. `AUTHENTIK_SECRET_KEY` comes
  from the SOPS secret through `global.envFrom`.
- `gapura-canary.yaml`: deployment `gapura-server-canary`, 1 replica of the
  Gapura image with the server pod's environment. Its pods carry the server
  labels, so the `authentik-server` Service sends them a share of the traffic
  (1 of 3 pods at the minimum scale).
- `image.yaml`: Flux `ImageRepository`, `ImagePolicy` (semver `>=0.1.0 <1.0.0`)
  and `ImageUpdateAutomation`, which writes each new release tag into
  `gapura-canary.yaml` on `master`.
- `secrets.yaml`: SOPS (age) encrypted `authentik-secret-key` and
  `postgres-creds`; the Flux Kustomization `apps-mysoc-authentik` decrypts it.

Changing `clusters/sea/apps/mysoc/authentik.yaml` (for example its
`decryption` block) is applied by the parent Kustomization `flux-system`.
Reconcile that one first and wait for it; a forced reconcile of
`apps-mysoc-authentik` alone can run before the parent and apply SOPS
secrets still encrypted (it happened on the first deploy, 2026-12-10).

Every authentik pod, the canary included, must run on `ctb-sin-vps01`
(`nodeSelector`), next to the database. On the home node each query is 20–57 ms
slower and logins time out (2026-12-10). With vps01 at about 85 % memory, the
canary replaces one stock server replica: the server runs 1 stock replica (HPA
off) plus `gapura-server-canary`, so Gapura takes about half the traffic.

Promotion to every server replica is a reviewed change: set
`server.image.repository: ghcr.io/kakushindev/gapura` and `server.image.tag` in
`release.yaml` (and move the image-policy marker there), then scale the canary
to 0.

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
- In production while it is a canary: `kubectl -n mysoc-authentik scale
  deploy/gapura-server-canary --replicas=0` takes it out at once, then set
  `replicas: 0` in `gapura-canary.yaml` so Flux keeps it there.
