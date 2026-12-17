# A. Health and outposts (P4, M15)

Scope and order: [PARALLEL_PLAN.md](../PARALLEL_PLAN.md). Not started.

## Notes (2026-12-17)

- `/-/health/live/` is already answered by the Rust server
  (`go_compat::health_live`), as 2026.2.7's Go server does.
- `/-/health/ready/` goes to Django's `ReadyView`, which only reconnects to
  the database and answers an empty 200 (503 on `OperationalError`). Most of
  the production requests Django still serves are these probes. Answering
  them natively is cheap, but while Django serves most traffic the probe is
  also the only signal that gunicorn still answers: a native probe must keep
  that (for example a bounded request to Django's `LiveView` at most once
  per few seconds, the database checked from Rust), or a hung gunicorn would
  stay in the endpoints. Decide with a measurement of who sends the probes
  (kubelet, `ak healthcheck`, outposts) before porting.
