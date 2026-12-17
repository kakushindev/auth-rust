# Releasing Gapura

## Versions

Gapura uses [Semantic Versioning](https://semver.org/). Each release also
names the authentik version it is compatible with (`io.gapura.authentik-compat`
image label, and the CHANGELOG entry). While the major version is 0, a minor
bump may change behaviour that operators see; a patch never does.

| Git ref | Image tags (`ghcr.io/kakushindev/gapura`) | Who uses it |
| --- | --- | --- |
| push to `main` | `main-<run number>`, `sha-<commit>` | development, staging |
| tag `vX.Y.Z` | `X.Y.Z`, `X.Y`, `latest`, `sha-<commit>` | production (Flux follows `X.Y.Z`) |
| tag `vX.Y.Z-rc.N` | `X.Y.Z-rc.N`, `sha-<commit>` | pre-release testing; no `latest` |

## Cutting a release

1. Run the full differential gate on the commit and keep the report:
   `scripts/full-gate.sh rust/target/m8-jobs/<name>`. All four groups must pass.
   It then writes `gate/passed.json` with a hash of `rust/` and `candidate/`.
   Commit it: the `ci` workflow refuses a release tag whose code is not the
   code that passed.
   Or rely on the `gate` workflow: a green run on the tagged commit is
   enough for `ci`.
2. For changes on a hot path, run `scripts/bench-hybrid.sh` and compare with
   the previous release.
3. Join the files in `changelog.d/` (one per branch) into `[Unreleased]`
   and delete them. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new
   `## [X.Y.Z] - YYYY-MM-DD` heading, update the links at the bottom, commit.
4. Tag and push:

   ```bash
   git tag -a vX.Y.Z -m "Gapura X.Y.Z"
   git push origin main vX.Y.Z
   ```

5. The `ci` workflow runs the checks, pushes the image and creates the GitHub
   Release from the CHANGELOG section (it fails if the section is missing).

## Deployment

Production (`apps.mysoc.id`, repository `omb-ipb-si/infrastructure`, branch
`master`, `apps/mysoc/authentik/`) runs a Flux `ImagePolicy` with the semver
range `>=0.1.0 <1.0.0`. A new `vX.Y.Z` tag is picked up within minutes: Flux
commits the new tag to `gapura-canary.yaml` and rolls the canary deployment.
See [CANARY.md](CANARY.md) for the rollout stages, switches and rollback.
