//! authentik-rs: `authentik native-worker`, the Rust worker for the actors
//! `ak_worker` ports (P5). It shares the Postgres task broker with the
//! Python worker (`ak worker`), which keeps running for every other actor
//! and for whatever this worker declines.
//!
//! `AUTHENTIK_RS_WORKER_ACTORS` (comma separated actor names) restricts it
//! to some of the ported actors.

use std::{pin::pin, time::Duration};

use ak_common::{
    arbiter::{Arbiter, Tasks},
    config, db,
};
use ak_worker::Settings;
use argh::FromArgs;
use eyre::Result;
use tracing::{info, warn};

#[derive(Debug, Default, FromArgs, PartialEq, Eq)]
/// Run the native (Rust) worker for the ported actors.
#[argh(subcommand, name = "native-worker")]
#[expect(
    clippy::empty_structs_with_brackets,
    reason = "argh doesn't support unit structs"
)]
pub(crate) struct Cli {}

/// `worker.consumer_listen_timeout`'s default.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(30);

async fn run(arbiter: Arbiter, settings: Settings) -> Result<()> {
    info!(actors = ?settings.actors, "starting the native worker");
    loop {
        let mut shutdown = pin!(arbiter.shutdown());
        match ak_worker::broker::run(db::get(), &settings, &mut shutdown).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                warn!(
                    ?err,
                    "native worker lost its database connection, restarting"
                );
                tokio::select! {
                    () = arbiter.shutdown() => return Ok(()),
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        }
    }
}

pub(crate) fn start(_cli: Cli, tasks: &mut Tasks) -> Result<()> {
    let only = std::env::var("AUTHENTIK_RS_WORKER_ACTORS").ok();
    let settings = Settings {
        actors: Settings::actors(only.as_deref()),
        listen_timeout: LISTEN_TIMEOUT,
        cache_timeout_policies: config::get().cache.timeout_policies,
    };
    let arbiter = tasks.arbiter();
    tasks
        .build_task()
        .name(&format!("{}::run", module_path!()))
        .spawn(run(arbiter, settings))?;
    Ok(())
}
