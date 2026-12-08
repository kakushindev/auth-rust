//! `authentik.outposts.tasks.outpost_session_end(session_id)`.
//!
//! Tells every outpost that a session ended: for each outpost, one channel-layer
//! message `{"type": "event.session.end", "session_id": sha256(key)}` per
//! websocket channel of its group (`build_outpost_group`).

use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::{
    Decline,
    channels::{self, Pack},
    db,
    message::{Arg, text},
    task::Ctx,
};

pub const SESSION_END: &str = "authentik.outposts.tasks.outpost_session_end";

/// `outpost_session_end(session_id)`.
pub async fn session_end(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    let [session] = args else {
        return Err(Decline("argument count"));
    };
    let session = text(session).ok_or(Decline("session id argument"))?;
    // `hash_session_key`: `session_key.encode("ascii")`.
    if !session.is_ascii() {
        return Err(Decline("non-ASCII session id"));
    }
    let hashed = hex::encode(Sha256::digest(session.as_bytes()));
    let outposts: Vec<Uuid> = sqlx::query_scalar("SELECT uuid FROM authentik_outposts_outpost")
        .fetch_all(&mut *ctx.conn)
        .await
        .map_err(db)?;
    let now = chrono::Utc::now();
    for outpost in outposts {
        let group = channels::group_name(&format!("group_outpost_{}", outpost.hyphenated()));
        channels::group_send(
            ctx.conn,
            &group,
            &[
                ("type", Pack::Str("event.session.end")),
                ("session_id", Pack::Str(&hashed)),
            ],
            now,
        )
        .await?;
    }
    Ok(())
}
