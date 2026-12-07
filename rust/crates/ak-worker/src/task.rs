//! One message processed the way authentik's dramatiq middlewares process
//! it, written in one transaction.
//!
//! Python, in `_WorkerThread.process_message` and the middleware chain:
//! `TaskStateBeforeMiddleware` (`consumed` → `preprocess`),
//! `TaskLogMiddleware` ("Task is being processed"), `TaskStateAfter`
//! (→ `running`), the actor (its own `Task.info/warning` logs, its writes
//! and sends), then in reverse order `TaskStateAfter` (→ `postprocess`),
//! `TaskLogMiddleware` ("Task finished processing without errors"),
//! `CurrentTask` (saves the row's own fields, unchanged here), `Results`
//! (`result = pickle.dumps(None)`, expiring after `DEFAULT_RESULT_TTL`,
//! 10 minutes) and finally the consumer's `ack` (`done`, `message = b""`,
//! `eta = NULL`).
//!
//! The intermediate states are only visible while the task runs; the rows
//! this leaves are the ones Python leaves. An actor that would raise in
//! Python (and so log an error, emit `system_task_exception` and retry) is
//! not reproduced: it declines, the transaction rolls back and the message
//! goes back to the Python worker.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Map, Value as Json};
use sqlx::{Connection as _, PgConnection};
use uuid::Uuid;

use crate::{Decline, actors, db, message::Message};

/// `class_to_path(TaskLogMiddleware)`.
const MIDDLEWARE_LOGGER: &str = "authentik.tasks.middleware.TaskLogMiddleware";

/// `pickle.dumps(None)`: the stored result of an actor returning `None`.
const RESULT_NONE: &[u8] = &[0x80, 0x05, b'N', b'.'];

/// `dramatiq.results.middleware.DEFAULT_RESULT_TTL` (ms).
const RESULT_TTL_MS: i64 = 600_000;

/// The claimed task row.
#[derive(Debug, Clone)]
pub struct Task {
    pub message_id: Uuid,
    pub actor_name: String,
    pub tenant: Uuid,
    pub uid: Option<String>,
}

impl Task {
    /// `Task.uid`: the actor name, then `:` and `_uid` when set.
    fn logger(&self) -> String {
        match self.uid.as_deref() {
            Some(uid) if !uid.is_empty() => format!("{}:{uid}", self.actor_name),
            _ => self.actor_name.clone(),
        }
    }
}

/// A `TaskLog` row (`LogEvent`).
struct Log {
    event: String,
    level: &'static str,
    logger: String,
    timestamp: DateTime<Utc>,
    attributes: Map<String, Json>,
}

/// What an actor sees: its transaction, its task and its log.
pub struct Ctx<'c> {
    pub conn: &'c mut PgConnection,
    pub task: &'c Task,
    /// Settings the actors read (`cache.timeout_policies`).
    pub settings: &'c crate::Settings,
    logs: Vec<Log>,
}

impl Ctx<'_> {
    fn log(&mut self, level: &'static str, event: String, attributes: Map<String, Json>) {
        let logger = self.task.logger();
        self.logs.push(Log {
            event,
            level,
            logger,
            timestamp: Utc::now(),
            attributes,
        });
    }

    /// `self.info(message, **attributes)`.
    pub fn info(&mut self, event: String, attributes: Map<String, Json>) {
        self.log("info", event, attributes);
    }

    /// `self.warning(message, **attributes)`.
    pub fn warning(&mut self, event: String, attributes: Map<String, Json>) {
        self.log("warning", event, attributes);
    }

    pub fn tenant(&self) -> Uuid {
        self.task.tenant
    }
}

fn middleware_log(event: &str) -> Log {
    Log {
        event: event.to_owned(),
        level: "info",
        logger: MIDDLEWARE_LOGGER.to_owned(),
        timestamp: Utc::now(),
        attributes: Map::new(),
    }
}

async fn write_logs(conn: &mut PgConnection, task: Uuid, logs: &[Log]) -> Result<(), Decline> {
    for log in logs {
        sqlx::query(
            "INSERT INTO authentik_tasks_tasklog (id, task_id, event, log_level, logger, \
             timestamp, attributes, previous) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, false)",
        )
        .bind(Uuid::new_v4())
        .bind(task)
        .bind(&log.event)
        .bind(log.level)
        .bind(&log.logger)
        .bind(log.timestamp)
        .bind(Json::Object(log.attributes.clone()).to_string())
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    }
    Ok(())
}

/// Run `message` for the claimed `task` on `conn`, inside one transaction.
/// Nothing is written unless the actor completes.
pub async fn process(
    conn: &mut PgConnection,
    task: &Task,
    message: &Message,
    settings: &crate::Settings,
) -> Result<(), Decline> {
    if !message.kwargs.is_empty() {
        return Err(Decline("keyword arguments"));
    }
    let mut tx = conn.begin().await.map_err(db)?;
    let mut ctx = Ctx {
        conn: &mut tx,
        task,
        settings,
        logs: vec![middleware_log("Task is being processed")],
    };
    actors::run(&mut ctx, message).await?;
    ctx.logs
        .push(middleware_log("Task finished processing without errors"));
    let logs = std::mem::take(&mut ctx.logs);
    write_logs(&mut tx, task.message_id, &logs).await?;
    let now = Utc::now();
    let expiry = now
        .checked_add_signed(TimeDelta::milliseconds(RESULT_TTL_MS))
        .ok_or(Decline("result expiry"))?;
    let done = sqlx::query(
        "UPDATE authentik_tasks_task SET state = 'done', message = ''::bytea, mtime = $2, eta = \
         NULL, result = $3, result_expiry = $4 WHERE message_id = $1 AND state = 'consumed'",
    )
    .bind(task.message_id)
    .bind(now)
    .bind(RESULT_NONE)
    .bind(expiry)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if done.rows_affected() != 1 {
        return Err(Decline("task state changed while processing"));
    }
    tx.commit().await.map_err(db)
}
