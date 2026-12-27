use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use silence_crypto::sealed::{decrypt_at_rest, encrypt_at_rest};
use silence_crypto::PublicIdentity;
use silence_protocol::{DagMessage, DiscordProfile, DiscoveryCard, GroupMetadata, MediaPointer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] silence_crypto::CryptoError),
    #[error("serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("record not found")]
    NotFound,
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalProfile {
    pub discord_profile: Option<DiscordProfile>,
    pub discord_client_id: String,
    pub discoverable_by_handle: bool,
    pub relays: Vec<String>,
    pub last_relay_sync_ts: u64,
    #[serde(default)]
    pub appear_offline: bool,
    #[serde(default)]
    pub ledger_addrs: Vec<String>,
    #[serde(default)]
    pub official_server_invite: String,
}

#[derive(Deserialize)]
struct LegacyLocalProfileV2 {
    discord_profile: Option<DiscordProfile>,
    discord_client_id: String,
    discoverable_by_handle: bool,
    relays: Vec<String>,
    last_relay_sync_ts: u64,
    appear_offline: bool,
    ledger_addr: String,
    official_server_invite: String,
}

#[derive(Deserialize)]
struct LegacyLocalProfileV1 {
    discord_profile: Option<DiscordProfile>,
    discord_client_id: String,
    discoverable_by_handle: bool,
    relays: Vec<String>,
    last_relay_sync_ts: u64,
}

impl Default for LocalProfile {
    fn default() -> Self {
        Self {
            discord_profile: None,
            discord_client_id: String::new(),
            discoverable_by_handle: true,
            relays: vec![
                "wss://relay.primal.net".into(),
                "wss://relay.nostr.band".into(),
                "wss://relay.damus.io".into(),
            ],
            last_relay_sync_ts: 0,
            appear_offline: false,
            ledger_addrs: Vec::new(),
            official_server_invite: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactRecord {
    pub pub_identity: PublicIdentity,
    pub profile: Option<DiscordProfile>,
    pub onion_addr: String,
    pub dm_group_id: [u8; 32],
    pub tofu_verified: bool,
    pub key_warning: Option<String>,
    pub last_seen_ms: u64,
}

impl ContactRecord {
    pub fn display_name(&self) -> String {
        if let Some(p) = &self.profile {
            p.display_name().to_string()
        } else {
            self.pub_identity.short_id()
        }
    }

    pub fn handle(&self) -> String {
        if let Some(p) = &self.profile {
            format!("@{}", p.username)
        } else {
            self.pub_identity.short_id()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestDirection {
    Incoming,
    Outgoing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestStatus {
    Pending,
    Accepted,
    Ignored,
    Blocked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeRequestRecord {
    pub request_id: [u8; 16],
    pub direction: RequestDirection,
    pub status: RequestStatus,
    pub peer_card: DiscoveryCard,
    pub intro_message: String,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupMemberRecord {
    pub pub_identity: PublicIdentity,
    pub profile: Option<DiscordProfile>,
    pub onion_addr: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteTokenRecord {
    pub token: [u8; 16],
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub max_uses: Option<u32>,
    pub uses: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupRecord {
    pub metadata: GroupMetadata,
    pub members: Vec<GroupMemberRecord>,
    pub active_invites: Vec<InviteTokenRecord>,
    pub epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryState {
    Sending,
    SentDirect,
    QueuedBlindRelay,
    Received,
    Failed(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub msg: DagMessage,
    pub delivery: DeliveryState,
}

/// Pure-Rust AEAD-encrypted SQLite storage engine.
/// Every sensitive column payload is encrypted with `XChaCha20-Poly1305` and domain-bound AAD
/// using the OS-keychain-backed `storage_master_key`. Zero plaintext messages, contacts,
/// keys, or media files are ever written to disk.
pub struct EncryptedStore {
    conn: Connection,
    master_key: [u8; 32],
    blobs_dir: PathBuf,
}

impl EncryptedStore {
    pub fn open(data_dir: &Path, master_key: [u8; 32]) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let blobs_dir = data_dir.join("encrypted_blobs");
        fs::create_dir_all(&blobs_dir)?;
        let db_path = data_dir.join("silencecord.db");
        let conn = Connection::open(db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(data_dir.join("silencecord.db"), fs::Permissions::from_mode(0o600));
        }
        let store = Self {
            conn,
            master_key,
            blobs_dir,
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory(master_key: [u8; 32], blobs_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&blobs_dir)?;
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            master_key,
            blobs_dir,
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.blobs_dir
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS profile (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                data_enc BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS contacts (
                pubkey BLOB PRIMARY KEY,
                data_enc BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS requests (
                request_id BLOB PRIMARY KEY,
                direction TEXT NOT NULL,
                status TEXT NOT NULL,
                data_enc BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS groups (
                group_id BLOB PRIMARY KEY,
                is_dm INTEGER NOT NULL,
                data_enc BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                msg_id BLOB PRIMARY KEY,
                group_id BLOB NOT NULL,
                hlc_ms INTEGER NOT NULL,
                data_enc BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_group ON messages(group_id, hlc_ms);
            CREATE TABLE IF NOT EXISTS mls_envelopes (
                env_hash BLOB PRIMARY KEY,
                group_id BLOB NOT NULL,
                created_at_ms INTEGER NOT NULL,
                env_enc BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_env_group ON mls_envelopes(group_id, created_at_ms);
            CREATE TABLE IF NOT EXISTS mls_state (
                key BLOB PRIMARY KEY,
                val_enc BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS media_blobs (
                media_id BLOB PRIMARY KEY,
                meta_enc BLOB NOT NULL,
                ciphertext_path TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS seen_relay_events (
                event_id TEXT PRIMARY KEY
            );
            ",
        )?;
        Ok(())
    }

    fn enc<T: Serialize>(&self, aad: &[u8], val: &T) -> Result<Vec<u8>> {
        let raw = postcard::to_allocvec(val)?;
        Ok(encrypt_at_rest(&self.master_key, aad, &raw)?)
    }

    fn dec<T: for<'de> Deserialize<'de>>(&self, aad: &[u8], blob: &[u8]) -> Result<T> {
        let raw = decrypt_at_rest(&self.master_key, aad, blob)?;
        Ok(postcard::from_bytes(&raw)?)
    }

    // ---- Profile ----
    pub fn load_profile(&self) -> Result<Option<LocalProfile>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT data_enc FROM profile WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        match row {
            Some(blob) => {
                let raw = decrypt_at_rest(&self.master_key, b"profile:1", &blob)?;
                let primary_err = match postcard::from_bytes::<LocalProfile>(&raw) {
                    Ok(profile) => return Ok(Some(profile)),
                    Err(e) => e,
                };
                if let Ok(legacy_v2) = postcard::from_bytes::<LegacyLocalProfileV2>(&raw) {
                    let trimmed = legacy_v2.ledger_addr.trim().to_string();
                    let ledger_addrs = if trimmed.is_empty() {
                        Vec::new()
                    } else {
                        vec![trimmed]
                    };
                    let migrated = LocalProfile {
                        discord_profile: legacy_v2.discord_profile,
                        discord_client_id: legacy_v2.discord_client_id,
                        discoverable_by_handle: legacy_v2.discoverable_by_handle,
                        relays: legacy_v2.relays,
                        last_relay_sync_ts: legacy_v2.last_relay_sync_ts,
                        appear_offline: legacy_v2.appear_offline,
                        ledger_addrs,
                        official_server_invite: legacy_v2.official_server_invite,
                    };
                    let _ = self.save_profile(&migrated);
                    return Ok(Some(migrated));
                }
                if let Ok(legacy) = postcard::from_bytes::<LegacyLocalProfileV1>(&raw) {
                    let migrated = LocalProfile {
                        discord_profile: legacy.discord_profile,
                        discord_client_id: legacy.discord_client_id,
                        discoverable_by_handle: legacy.discoverable_by_handle,
                        relays: legacy.relays,
                        last_relay_sync_ts: legacy.last_relay_sync_ts,
                        appear_offline: false,
                        ledger_addrs: Vec::new(),
                        official_server_invite: String::new(),
                    };
                    let _ = self.save_profile(&migrated);
                    return Ok(Some(migrated));
                }
                Err(StorageError::Postcard(primary_err))
            }
            None => Ok(None),
        }
    }

    pub fn save_profile(&self, profile: &LocalProfile) -> Result<()> {
        let enc = self.enc(b"profile:1", profile)?;
        self.conn.execute(
            "INSERT INTO profile(id, data_enc) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET data_enc = excluded.data_enc",
            params![enc],
        )?;
        Ok(())
    }

    // ---- Contacts ----
    pub fn upsert_contact(&self, contact: &ContactRecord) -> Result<()> {
        let key = &contact.pub_identity.ed25519_pub;
        let aad = [b"contact:".as_slice(), key].concat();
        let enc = self.enc(&aad, contact)?;
        self.conn.execute(
            "INSERT INTO contacts(pubkey, data_enc) VALUES (?1, ?2)
             ON CONFLICT(pubkey) DO UPDATE SET data_enc = excluded.data_enc",
            params![key.as_slice(), enc],
        )?;
        Ok(())
    }

    pub fn get_contact(&self, ed25519_pub: &[u8; 32]) -> Result<Option<ContactRecord>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT data_enc FROM contacts WHERE pubkey = ?1",
                params![ed25519_pub.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(blob) => {
                let aad = [b"contact:".as_slice(), ed25519_pub].concat();
                Ok(Some(self.dec(&aad, &blob)?))
            }
            None => Ok(None),
        }
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        let mut stmt = self.conn.prepare("SELECT pubkey, data_enc FROM contacts")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (pk, blob) = row?;
            let aad = [b"contact:".as_slice(), pk.as_slice()].concat();
            out.push(self.dec(&aad, &blob)?);
        }
        out.sort_by_key(|c: &ContactRecord| c.display_name().to_lowercase());
        Ok(out)
    }

    // ---- Handshake Requests ----
    pub fn upsert_request(&self, req: &HandshakeRequestRecord) -> Result<()> {
        let aad = [b"request:".as_slice(), &req.request_id].concat();
        let enc = self.enc(&aad, req)?;
        let dir = format!("{:?}", req.direction);
        let st = format!("{:?}", req.status);
        self.conn.execute(
            "INSERT INTO requests(request_id, direction, status, data_enc) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(request_id) DO UPDATE SET direction = excluded.direction, status = excluded.status, data_enc = excluded.data_enc",
            params![req.request_id.as_slice(), dir, st, enc],
        )?;
        Ok(())
    }

    pub fn get_request(&self, request_id: &[u8; 16]) -> Result<Option<HandshakeRequestRecord>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT data_enc FROM requests WHERE request_id = ?1",
                params![request_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(blob) => {
                let aad = [b"request:".as_slice(), request_id].concat();
                Ok(Some(self.dec(&aad, &blob)?))
            }
            None => Ok(None),
        }
    }

    pub fn list_requests(&self) -> Result<Vec<HandshakeRequestRecord>> {
        let mut stmt = self
            .conn
            .prepare("SELECT request_id, data_enc FROM requests")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, blob) = row?;
            let aad = [b"request:".as_slice(), id.as_slice()].concat();
            out.push(self.dec(&aad, &blob)?);
        }
        out.sort_by(|a: &HandshakeRequestRecord, b| b.created_at_ms.cmp(&a.created_at_ms));
        Ok(out)
    }

    // ---- Groups ----
    pub fn upsert_group(&self, group: &GroupRecord) -> Result<()> {
        let gid = &group.metadata.group_id;
        let aad = [b"group:".as_slice(), gid].concat();
        let enc = self.enc(&aad, group)?;
        self.conn.execute(
            "INSERT INTO groups(group_id, is_dm, data_enc) VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id) DO UPDATE SET is_dm = excluded.is_dm, data_enc = excluded.data_enc",
            params![gid.as_slice(), i32::from(group.metadata.is_dm), enc],
        )?;
        Ok(())
    }

    pub fn get_group(&self, group_id: &[u8; 32]) -> Result<Option<GroupRecord>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT data_enc FROM groups WHERE group_id = ?1",
                params![group_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(blob) => {
                let aad = [b"group:".as_slice(), group_id].concat();
                Ok(Some(self.dec(&aad, &blob)?))
            }
            None => Ok(None),
        }
    }

    pub fn list_groups(&self) -> Result<Vec<GroupRecord>> {
        let mut stmt = self.conn.prepare("SELECT group_id, data_enc FROM groups")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (gid, blob) = row?;
            let aad = [b"group:".as_slice(), gid.as_slice()].concat();
            out.push(self.dec(&aad, &blob)?);
        }
        out.sort_by_key(|g: &GroupRecord| g.metadata.name.to_lowercase());
        Ok(out)
    }

    pub fn list_all_group_ids(&self) -> Result<Vec<[u8; 32]>> {
        let mut stmt = self.conn.prepare("SELECT group_id FROM groups")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let v = row?;
            if let Ok(arr) = <[u8; 32]>::try_from(v) {
                out.push(arr);
            }
        }
        Ok(out)
    }

    // ---- Messages ----
    pub fn upsert_message(&self, stored: &StoredMessage) -> Result<()> {
        let id = &stored.msg.msg_id;
        let aad = [b"msg:".as_slice(), id].concat();
        let enc = self.enc(&aad, stored)?;
        self.conn.execute(
            "INSERT INTO messages(msg_id, group_id, hlc_ms, data_enc) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(msg_id) DO UPDATE SET data_enc = excluded.data_enc",
            params![
                id.as_slice(),
                stored.msg.group_id.as_slice(),
                stored.msg.hlc_ms as i64,
                enc
            ],
        )?;
        Ok(())
    }

    pub fn list_messages(&self, group_id: &[u8; 32]) -> Result<Vec<StoredMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT msg_id, data_enc FROM messages WHERE group_id = ?1 ORDER BY hlc_ms ASC",
        )?;
        let rows = stmt.query_map(params![group_id.as_slice()], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, blob) = row?;
            let aad = [b"msg:".as_slice(), id.as_slice()].concat();
            out.push(self.dec(&aad, &blob)?);
        }
        Ok(out)
    }

    pub fn latest_msg_ids(&self, group_id: &[u8; 32], limit: usize) -> Result<Vec<[u8; 32]>> {
        let mut stmt = self.conn.prepare(
            "SELECT msg_id FROM messages WHERE group_id = ?1 ORDER BY hlc_ms DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![group_id.as_slice(), limit as i64], |r| {
            r.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            let v = row?;
            if let Ok(arr) = <[u8; 32]>::try_from(v) {
                out.push(arr);
            }
        }
        Ok(out)
    }

    // ---- Raw Encrypted MLS Envelopes (for peer-assisted DAG sync) ----
    pub fn store_mls_envelope(&self, group_id: &[u8; 32], env_hash: &[u8; 32], envelope: &[u8], now_ms: u64) -> Result<()> {
        let aad = [b"mls_env:".as_slice(), env_hash].concat();
        let enc = encrypt_at_rest(&self.master_key, &aad, envelope)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO mls_envelopes(env_hash, group_id, created_at_ms, env_enc) VALUES (?1, ?2, ?3, ?4)",
            params![env_hash.as_slice(), group_id.as_slice(), now_ms as i64, enc],
        )?;
        Ok(())
    }

    pub fn list_mls_envelopes(&self, group_id: &[u8; 32], limit: usize) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT env_hash, env_enc FROM mls_envelopes WHERE group_id = ?1 ORDER BY created_at_ms ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![group_id.as_slice(), limit as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (hash, enc) = row?;
            let aad = [b"mls_env:".as_slice(), hash.as_slice()].concat();
            out.push(decrypt_at_rest(&self.master_key, &aad, &enc)?);
        }
        Ok(out)
    }

    // ---- Persistent Encrypted MLS Snapshot ----
    pub fn save_mls_snapshot(&self, snapshot: &[u8]) -> Result<()> {
        let enc = encrypt_at_rest(&self.master_key, b"mls_state:snapshot", snapshot)?;
        self.conn.execute(
            "INSERT INTO mls_state(key, val_enc) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET val_enc = excluded.val_enc",
            params![b"snapshot".as_slice(), enc],
        )?;
        Ok(())
    }

    pub fn load_mls_snapshot(&self) -> Result<Option<Vec<u8>>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT val_enc FROM mls_state WHERE key = ?1",
                params![b"snapshot".as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(enc) => Ok(Some(decrypt_at_rest(
                &self.master_key,
                b"mls_state:snapshot",
                &enc,
            )?)),
            None => Ok(None),
        }
    }

    // ---- Encrypted SCMF Media Blobs (Ciphertext Only on Disk) ----
    pub fn media_blob_path(&self, media_id: &[u8; 32]) -> PathBuf {
        self.blobs_dir.join(format!("{}.scmf", hex::encode(media_id)))
    }

    pub fn save_media_blob(&self, ptr: &MediaPointer, ciphertext: &[u8]) -> Result<PathBuf> {
        let path = self.media_blob_path(&ptr.media_id);
        fs::write(&path, ciphertext)?;
        self.register_existing_media_blob(ptr, &path)?;
        Ok(path)
    }

    pub fn register_existing_media_blob(&self, ptr: &MediaPointer, path: &Path) -> Result<()> {
        let aad = [b"media:".as_slice(), &ptr.media_id].concat();
        let meta_enc = self.enc(&aad, ptr)?;
        self.conn.execute(
            "INSERT INTO media_blobs(media_id, meta_enc, ciphertext_path) VALUES (?1, ?2, ?3)
             ON CONFLICT(media_id) DO UPDATE SET meta_enc = excluded.meta_enc, ciphertext_path = excluded.ciphertext_path",
            params![ptr.media_id.as_slice(), meta_enc, path.to_string_lossy().to_string()],
        )?;
        Ok(())
    }

    pub fn has_media_blob(&self, media_id: &[u8; 32]) -> bool {
        self.media_blob_path(media_id).exists()
    }

    pub fn load_media_blob_bytes(&self, media_id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let path = self.media_blob_path(media_id);
        if path.exists() {
            Ok(Some(fs::read(path)?))
        } else {
            Ok(None)
        }
    }

    // ---- Seen Blind Relay Events ----
    pub fn mark_relay_event_seen(&self, event_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO seen_relay_events(event_id) VALUES (?1)",
            params![event_id],
        )?;
        Ok(changed > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silence_crypto::IdentityKeys;
    use silence_protocol::{ChatContent, DagMessage};

    #[test]
    fn sqlite_encrypts_at_rest_and_survives_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "silencecord-storage-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let keys = IdentityKeys::generate().unwrap();
        let master = *keys.storage_master_key();
        let secret_text = "ULTRA_SECRET_CANARY_TEXT_987654";

        {
            let store = EncryptedStore::open(&dir, master).unwrap();
            let mut profile = LocalProfile::default();
            profile.discord_client_id = "1234567890".into();
            store.save_profile(&profile).unwrap();

            let msg = DagMessage::new(
                [1u8; 32],
                keys.public_identity().ed25519_pub,
                1000,
                0,
                vec![],
                ChatContent::Text {
                    body: secret_text.into(),
                    reply_to: None,
                    embeds: vec![],
                    attachments: vec![],
                },
            )
            .unwrap();
            store
                .upsert_message(&StoredMessage {
                    msg,
                    delivery: DeliveryState::SentDirect,
                })
                .unwrap();
        }

        // Verify raw sqlite file contains zero plaintext occurrences
        let db_bytes = fs::read(dir.join("silencecord.db")).unwrap();
        assert!(
            !db_bytes
                .windows(secret_text.len())
                .any(|w| w == secret_text.as_bytes()),
            "plaintext leaked into sqlite database file!"
        );

        // Reopen and verify full round-trip
        let store2 = EncryptedStore::open(&dir, master).unwrap();
        let msgs = store2.list_messages(&[1u8; 32]).unwrap();
        assert_eq!(msgs.len(), 1);
        match &msgs[0].msg.content {
            ChatContent::Text { body, .. } => assert_eq!(body, secret_text),
            _ => panic!("wrong content"),
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
