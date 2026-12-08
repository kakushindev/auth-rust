//! A native worker for authentik's hottest dramatiq actors (P5 / M13).
//!
//! It consumes the same Postgres task broker as the Python worker
//! (`authentik_tasks_task`, see [`broker`]) but only claims the messages
//! of the actors in [`actors::PORTED`], and of those only the ones it can
//! reproduce: everything else is left to, or handed back to, the Python
//! worker. Both can run against one database.

pub mod actors;
pub mod broker;
pub mod channels;
pub mod message;
pub mod policy;
mod printable;
pub mod pyrepr;
pub mod task;

use std::time::Duration;

/// Why a message is left to the Python worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decline(pub &'static str);

pub(crate) fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// What the worker reads from authentik's configuration.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The actors to claim (a subset of [`actors::PORTED`]).
    pub actors: Vec<String>,
    /// `worker.consumer_listen_timeout`.
    pub listen_timeout: Duration,
    /// `cache.timeout_policies` (seconds).
    pub cache_timeout_policies: i64,
}

impl Settings {
    /// All ported actors, or the ported ones among `only` (a comma
    /// separated list of actor names).
    pub fn actors(only: Option<&str>) -> Vec<String> {
        actors::PORTED
            .iter()
            .filter(|name| {
                only.is_none_or(|list| list.split(',').any(|item| item.trim() == **name))
            })
            .map(|name| (*name).to_owned())
            .collect()
    }
}
