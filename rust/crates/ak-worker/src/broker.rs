//! The consumer side of `django_dramatiq_postgres.broker.PostgresBroker`
//! (`_PostgresConsumer`), restricted to the actors this crate ports, so
//! that this worker and the Python one can share the queue.
//!
//! Python's protocol, kept here:
//!
//! - Workers `LISTEN` on `authentik.tasks.<queue>.enqueue`; the task table's
//!   deferred trigger notifies the message id of every row that becomes
//!   `queued` without an `eta`. Without notifications a worker reads the
//!   pending rows (not `done`/`rejected`, `eta` not beyond the listen
//!   timeout, `eta` ascending, nulls first).
//! - A worker claims a message with one `UPDATE … SET state = 'consumed'`
//!   whose condition includes `pg_try_advisory_lock(<lock id>)`, the lock
//!   id being `pglock`'s cast of `authentik.tasks.<queue>.lock.<id>`, held
//!   on a dedicated connection until the message is acked and then
//!   released. Whoever holds the lock owns the message.
//! - `ack` sets `done` (see `task`); `requeue` sets the state back to
//!   `queued` without touching anything else.
//!
//! Added for sharing: this worker only claims messages of its actors (it
//! checks the actor before taking the lock) and only for the public schema
//! tenant. A message an actor declines is put back to `queued` while the
//! lock is still held, the lock is released and the id is notified again,
//! so a Python worker picks it up; this worker then ignores the id for a
//! while.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use chrono::{TimeDelta, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::{
    PgConnection, PgPool, Row as _,
    postgres::{PgListener, PgNotification},
};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{Decline, Settings, message, task};

const QUEUE: &str = "default";
/// How long a declined message is left to the Python worker before this
/// worker looks at it again.
const DECLINE_MEMORY: Duration = Duration::from_mins(10);

fn channel(identifier: &str) -> String {
    format!("authentik.tasks.{QUEUE}.{identifier}")
}

/// `pglock.core._cast_lock_id(str)`: the first 8 bytes of the SHA-256 of
/// the id, little endian, signed.
pub fn lock_id(message_id: Uuid) -> i64 {
    let digest = Sha256::digest(format!("{}.{}", channel("lock"), message_id).as_bytes());
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    i64::from_le_bytes(bytes)
}

struct Consumer<'a> {
    pool: &'a PgPool,
    settings: &'a Settings,
    /// The advisory locks live on this connection.
    locks: PgConnection,
    declined: HashMap<Uuid, Instant>,
    pending: Vec<Uuid>,
}

impl Consumer<'_> {
    fn listen_timeout(&self) -> TimeDelta {
        TimeDelta::from_std(self.settings.listen_timeout).unwrap_or(TimeDelta::seconds(30))
    }

    fn remembered_decline(&mut self, id: Uuid) -> bool {
        self.declined.retain(|_, at| at.elapsed() < DECLINE_MEMORY);
        self.declined.contains_key(&id)
    }

    /// `_fetch_pending_messages`, for this worker's actors.
    async fn fetch_pending(&mut self) -> Result<(), sqlx::Error> {
        let horizon = Utc::now() + self.listen_timeout();
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT t.message_id FROM authentik_tasks_task t JOIN authentik_tenants_tenant n ON \
             n.tenant_uuid = t.tenant_id AND n.ready WHERE t.queue_name = $1 AND t.state NOT IN \
             ('done', 'rejected') AND NOT (t.eta >= $2 AND t.eta IS NOT NULL) AND t.actor_name = \
             ANY($3) ORDER BY t.eta ASC NULLS FIRST LIMIT 1000",
        )
        .bind(QUEUE)
        .bind(horizon)
        .bind(&self.settings.actors)
        .fetch_all(self.pool)
        .await?;
        // Popped from the end: keep the query's order.
        self.pending = ids.into_iter().rev().collect();
        Ok(())
    }

    /// The task, when it is one of ours and claimable (no lock taken).
    async fn eligible(&self, id: Uuid) -> Result<Option<task::Task>, sqlx::Error> {
        let horizon = Utc::now() + self.listen_timeout();
        let row = sqlx::query(
            "SELECT t.actor_name, t.tenant_id, t._uid, n.schema_name FROM authentik_tasks_task t \
             JOIN authentik_tenants_tenant n ON n.tenant_uuid = t.tenant_id AND n.ready WHERE \
             t.message_id = $1 AND t.queue_name = $2 AND t.state NOT IN ('done', 'rejected') AND \
             (t.eta < $3 OR t.eta IS NULL) AND t.actor_name = ANY($4)",
        )
        .bind(id)
        .bind(QUEUE)
        .bind(horizon)
        .bind(&self.settings.actors)
        .fetch_optional(self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let schema: String = row.try_get(3)?;
        if schema != "public" {
            return Ok(None);
        }
        Ok(Some(task::Task {
            message_id: id,
            actor_name: row.try_get(0)?,
            tenant: row.try_get(1)?,
            uid: row.try_get(2)?,
        }))
    }

    /// `_consume_one`'s claim; the message body when this worker owns it.
    async fn claim(&mut self, id: Uuid) -> Result<Option<Vec<u8>>, sqlx::Error> {
        let now = Utc::now();
        let claimed = sqlx::query(
            "UPDATE authentik_tasks_task SET state = 'consumed', mtime = $2 WHERE message_id = $1 \
             AND state <> ALL($3) AND (eta < $4 OR eta IS NULL) AND pg_try_advisory_lock($5)",
        )
        .bind(id)
        .bind(now)
        .bind(["done", "rejected"])
        .bind(now + self.listen_timeout())
        .bind(lock_id(id))
        .execute(&mut self.locks)
        .await?;
        if claimed.rows_affected() != 1 {
            self.unlock(id).await?;
            return Ok(None);
        }
        let body: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT message FROM authentik_tasks_task WHERE message_id = $1")
                .bind(id)
                .fetch_optional(self.pool)
                .await?
                .flatten();
        Ok(body)
    }

    async fn unlock(&mut self, id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(lock_id(id))
            .execute(&mut self.locks)
            .await?;
        Ok(())
    }

    /// Hand a claimed message back to the Python worker.
    async fn requeue(&mut self, id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE authentik_tasks_task SET state = 'queued' WHERE message_id = $1 AND state = \
             'consumed'",
        )
        .bind(id)
        .execute(self.pool)
        .await?;
        self.unlock(id).await?;
        // The trigger's notification went out while the lock was held.
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(channel("enqueue"))
            .bind(id.to_string())
            .execute(self.pool)
            .await?;
        self.declined.insert(id, Instant::now());
        Ok(())
    }

    async fn consume(&mut self, id: Uuid) -> Result<(), sqlx::Error> {
        if self.remembered_decline(id) {
            return Ok(());
        }
        let Some(task) = self.eligible(id).await? else {
            return Ok(());
        };
        let Some(body) = self.claim(id).await? else {
            debug!(message_id = %id, "message already consumed, skipping");
            return Ok(());
        };
        let outcome = match message::decode(&body) {
            Ok(message) if message.actor_name == task.actor_name => {
                let mut conn = self.pool.acquire().await?;
                task::process(&mut conn, &task, &message, self.settings).await
            }
            Ok(_) => Err(Decline("actor name mismatch")),
            Err(decline) => Err(decline),
        };
        match outcome {
            Ok(()) => {
                self.unlock(id).await?;
                info!(
                    message_id = %id,
                    actor = task.actor_name,
                    "authentik-rs worker: task processed natively"
                );
            }
            Err(Decline(reason)) => {
                self.requeue(id).await?;
                info!(
                    message_id = %id,
                    actor = task.actor_name,
                    reason,
                    "authentik-rs worker: task declined to the Python worker"
                );
            }
        }
        Ok(())
    }
}

fn payload_ids(notification: &PgNotification) -> Option<Uuid> {
    Uuid::parse_str(notification.payload()).ok()
}

/// Consume messages until `shutdown` resolves.
///
/// # Errors
///
/// A database error the loop cannot continue from (the caller restarts it).
pub async fn run<S: Future<Output = ()> + Unpin>(
    pool: &PgPool,
    settings: &Settings,
    shutdown: &mut S,
) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(&channel("enqueue")).await?;
    let locks = pool.acquire().await?.detach();
    let mut consumer = Consumer {
        pool,
        settings,
        locks,
        declined: HashMap::new(),
        pending: Vec::new(),
    };
    // Messages enqueued before this worker listened.
    consumer.fetch_pending().await?;
    let mut last_fetch = Instant::now();
    loop {
        if consumer.pending.is_empty() {
            tokio::select! {
                () = &mut *shutdown => return Ok(()),
                received = tokio::time::timeout(settings.listen_timeout, listener.recv()) => {
                    match received {
                        Ok(Ok(notification)) => {
                            consumer.pending.extend(payload_ids(&notification));
                            while let Some(more) = listener.next_buffered() {
                                consumer.pending.extend(payload_ids(&more));
                            }
                        }
                        Ok(Err(err)) => {
                            warn!(?err, "authentik-rs worker: listen connection failed");
                            return Err(err);
                        }
                        Err(_) => {}
                    }
                }
            }
            if consumer.pending.is_empty() || last_fetch.elapsed() >= settings.listen_timeout {
                let notified = std::mem::take(&mut consumer.pending);
                consumer.fetch_pending().await?;
                consumer.pending.extend(notified);
                last_fetch = Instant::now();
            }
        }
        while let Some(id) = consumer.pending.pop() {
            consumer.consume(id).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_ids_match_pglock() {
        // int.from_bytes(sha256(b"authentik.tasks.default.lock.00000000-0000-0000-0000-000000000001").digest()[:8], "little", signed=True)
        assert_eq!(lock_id(Uuid::from_u128(1)), -1_499_556_660_753_883_172);
    }
}
