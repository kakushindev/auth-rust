//! `django_channels_postgres`'s `group_send` (and `group_send_blocking`).
//!
//! One `Message` row per distinct channel of the group, holding
//! `zlib.compress(msgpack.packb(message, use_bin_type=True), 6)` and
//! expiring after the layer's 60 seconds. The table's deferred trigger
//! notifies the receivers.
//!
//! The rows carry the same message; its compressed bytes come from
//! `flate2`, not from Python's zlib, and decompress to the same msgpack.

use std::io::Write as _;

use chrono::{DateTime, TimeDelta, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::Decline;

/// The layer's `prefix` (`asgi`) group key.
fn group_key(group: &str) -> String {
    format!("asgi.group.{group}")
}

/// `sha256(f"{connection.schema_name}/{name}").hexdigest()`: authentik's
/// group names (`build_outpost_group`, `build_user_group`) in the public
/// schema.
pub fn group_name(name: &str) -> String {
    hex::encode(Sha256::digest(format!("public/{name}").as_bytes()))
}

/// A msgpack value.
pub enum Pack<'a> {
    Str(&'a str),
}

fn pack_str(out: &mut Vec<u8>, s: &str) -> Result<(), Decline> {
    let len = s.len();
    if let Ok(small) = u8::try_from(len)
        && small < 32
    {
        out.push(0xa0 | small);
    } else if let Ok(len) = u8::try_from(len) {
        out.extend([0xd9, len]);
    } else if let Ok(len) = u16::try_from(len) {
        out.push(0xda);
        out.extend(len.to_be_bytes());
    } else {
        return Err(Decline("msgpack string length"));
    }
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// `msgpack.packb(dict, use_bin_type=True)` for a small dict of strings.
fn packb(items: &[(&str, Pack<'_>)]) -> Result<Vec<u8>, Decline> {
    let mut out = Vec::new();
    let len = u8::try_from(items.len())
        .ok()
        .filter(|&n| n < 16)
        .ok_or(Decline("msgpack map size"))?;
    out.push(0x80 | len);
    for (key, value) in items {
        pack_str(&mut out, key)?;
        match value {
            Pack::Str(s) => pack_str(&mut out, s)?,
        }
    }
    Ok(out)
}

/// `PostgresChannelLayerLoopProxy.serialize`.
pub fn serialize(items: &[(&str, Pack<'_>)]) -> Result<Vec<u8>, Decline> {
    let packed = packb(items)?;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder
        .write_all(&packed)
        .map_err(|_| Decline("zlib compress"))?;
    encoder.finish().map_err(|_| Decline("zlib compress"))
}

/// The distinct channels of a group (`SELECT DISTINCT channel … WHERE
/// group_key = %s`; expired memberships included, as there).
pub async fn group_channels(conn: &mut PgConnection, group: &str) -> Result<Vec<String>, Decline> {
    sqlx::query_scalar(
        "SELECT DISTINCT channel FROM django_channels_postgres_groupchannel WHERE group_key = $1",
    )
    .bind(group_key(group))
    .fetch_all(conn)
    .await
    .map_err(crate::db)
}

/// `group_send`: the message once per channel of the group.
pub async fn group_send(
    conn: &mut PgConnection,
    group: &str,
    message: &[(&str, Pack<'_>)],
    now: DateTime<Utc>,
) -> Result<usize, Decline> {
    let serialized = serialize(message)?;
    let channels = group_channels(conn, group).await?;
    let expires = now
        .checked_add_signed(TimeDelta::seconds(60))
        .ok_or(Decline("channel message expiry"))?;
    for channel in &channels {
        sqlx::query(
            "INSERT INTO django_channels_postgres_message (id, channel, message, expires) VALUES \
             ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(channel)
        .bind(&serialized)
        .bind(expires)
        .execute(&mut *conn)
        .await
        .map_err(crate::db)?;
    }
    Ok(channels.len())
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    #[test]
    fn packs_like_msgpack_python() {
        // msgpack.packb({"type": "event.session.end", "session_id": "ab"}, use_bin_type=True)
        assert_eq!(
            hex::encode(
                packb(&[
                    ("type", Pack::Str("event.session.end")),
                    ("session_id", Pack::Str("ab")),
                ])
                .expect("pack")
            ),
            "82a474797065b16576656e742e73657373696f6e2e656e64aa73657373696f6e5f6964a26162"
        );
        let long = "a".repeat(64);
        let packed = packb(&[("s", Pack::Str(&long))]).expect("pack");
        assert_eq!(packed.get(..4), Some(&[0x81, 0xa1, b's', 0xd9][..]));
        assert_eq!(packed.get(4), Some(&64));
    }

    #[test]
    fn serialized_message_decompresses() {
        let data = serialize(&[("type", Pack::Str("event.update"))]).expect("serialize");
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(&data[..])
            .read_to_end(&mut out)
            .expect("zlib");
        assert_eq!(
            out,
            packb(&[("type", Pack::Str("event.update"))]).expect("pack")
        );
    }

    #[test]
    fn group_names_hash_the_schema() {
        assert_eq!(
            group_name("group_outpost_x"),
            hex::encode(Sha256::digest(b"public/group_outpost_x"))
        );
    }
}
