use serde::{Deserialize, Serialize};
use silence_crypto::{IdentityKeys, PublicIdentity};

use crate::{ProtocolError, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordProfile {
    pub discord_id: String,
    pub username: String,
    pub global_name: Option<String>,
    pub avatar_hash: Option<String>,
}

impl DiscordProfile {
    pub fn display_name(&self) -> &str {
        self.global_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.username)
    }

    pub fn avatar_url(&self) -> Option<String> {
        self.avatar_hash.as_ref().map(|h| {
            format!(
                "https://cdn.discordapp.com/avatars/{}/{h}.png?size=128",
                self.discord_id
            )
        })
    }

    pub fn discord_deep_link(&self) -> String {
        format!("discord://-/users/{}", self.discord_id)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveryCard {
    pub profile: Option<DiscordProfile>,
    pub pub_identity: PublicIdentity,
    pub onion_addr: String,
    pub key_package: Vec<u8>,
    pub created_at_ms: u64,
    pub signature: Vec<u8>,
}

impl DiscoveryCard {
    fn signable_bytes(&self) -> Result<Vec<u8>> {
        let tuple = (
            b"silencecord-discovery-card-v1",
            &self.profile,
            &self.pub_identity,
            &self.onion_addr,
            &self.key_package,
            self.created_at_ms,
        );
        Ok(postcard::to_allocvec(&tuple)?)
    }

    pub fn create_signed(
        keys: &IdentityKeys,
        profile: Option<DiscordProfile>,
        onion_addr: String,
        key_package: Vec<u8>,
        created_at_ms: u64,
    ) -> Result<Self> {
        let mut card = Self {
            profile,
            pub_identity: keys.public_identity(),
            onion_addr,
            key_package,
            created_at_ms,
            signature: Vec::new(),
        };
        let msg = card.signable_bytes()?;
        card.signature = keys.sign(&msg);
        Ok(card)
    }

    pub fn verify(&self) -> Result<()> {
        let msg = self.signable_bytes()?;
        self.pub_identity
            .verify_signature(&msg, &self.signature)
            .map_err(|_| ProtocolError::InvalidSignature)
    }

    pub fn display_handle(&self) -> String {
        if let Some(p) = &self.profile {
            format!("@{}", p.username)
        } else {
            self.pub_identity.short_id()
        }
    }

    /// Computes a deterministic opaque lookup tag for a Discord handle so blind relays
    /// do not expose plaintext usernames in query tags.
    pub fn handle_lookup_key(handle: &str) -> [u8; 32] {
        let normalized = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"silencecord-handle-lookup-v1");
        hasher.update(normalized.as_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Derives a personal blind offline mailbox ID from a peer's Ed25519 public key.
    /// Anyone who has a peer's DiscoveryCard or contact link can drop sealed envelopes here.
    pub fn personal_mailbox_id(ed25519_pub: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"silencecord-personal-mailbox-id-v1");
        hasher.update(ed25519_pub);
        *hasher.finalize().as_bytes()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeRequest {
    pub request_id: [u8; 16],
    pub sender_card: DiscoveryCard,
    pub intro_message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeAccept {
    pub request_id: [u8; 16],
    pub dm_group_id: [u8; 32],
    pub welcome_bytes: Vec<u8>,
    pub acceptor_card: DiscoveryCard,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupMetadata {
    pub group_id: [u8; 32],
    pub name: String,
    pub icon_png: Option<Vec<u8>>,
    pub created_by: [u8; 32],
    pub is_dm: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupInviteProposal {
    pub group_id: [u8; 32],
    pub group_name: String,
    pub icon_png: Option<Vec<u8>>,
    pub invite_token: [u8; 16],
    pub inviter_onion: String,
    pub inviter_pubkey: [u8; 32],
    pub expires_at_ms: Option<u64>,
    pub max_uses: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupJoinRequest {
    pub group_id: [u8; 32],
    pub invite_token: [u8; 16],
    pub joiner_card: DiscoveryCard,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupJoinWelcome {
    pub group_id: [u8; 32],
    pub metadata: GroupMetadata,
    pub welcome_bytes: Vec<u8>,
    pub peer_onions: Vec<(PublicIdentity, String, Option<DiscordProfile>)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RichEmbed {
    pub url: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub site_name: Option<String>,
    pub thumbnail_bytes: Option<Vec<u8>>,
    pub thumbnail_mime: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MediaPointer {
    pub media_id: [u8; 32],
    pub filename: String,
    pub mime: String,
    pub plaintext_size: u64,
    pub ciphertext_size: u64,
    pub file_key: [u8; 32],
    pub chunk_size: u32,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub thumbnail_bytes: Option<Vec<u8>>,
    /// If the encrypted SCMF payload is small (< 48 KiB), it is inlined directly
    /// inside the MLS encrypted message so it works even completely offline.
    pub inline_ciphertext: Option<Vec<u8>>,
    pub seeder_onions: Vec<String>,
}

impl MediaPointer {
    pub fn is_image(&self) -> bool {
        self.mime.starts_with("image/") && self.mime != "image/gif"
    }

    pub fn is_gif(&self) -> bool {
        self.mime == "image/gif"
    }

    pub fn is_video(&self) -> bool {
        self.mime.starts_with("video/")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ChatContent {
    Text {
        body: String,
        reply_to: Option<[u8; 32]>,
        embeds: Vec<RichEmbed>,
        attachments: Vec<MediaPointer>,
    },
    Reaction {
        target_msg_id: [u8; 32],
        emoji: String,
        add: bool,
    },
    Edit {
        target_msg_id: [u8; 32],
        new_body: String,
    },
    Delete {
        target_msg_id: [u8; 32],
    },
    GroupInviteCard(GroupInviteProposal),
    GroupMetaUpdate(GroupMetadata),
    KeyPackageRefresh(Vec<u8>),
    PeerAnnouncement {
        pub_identity: PublicIdentity,
        onion_addr: String,
        profile: Option<DiscordProfile>,
    },
    DisappearingTimerUpdate {
        ttl_secs: Option<u64>,
    },
    Expiring {
        ttl_secs: u64,
        inner: Box<ChatContent>,
    },
}

impl ChatContent {
    /// Returns the inner message content (unwrapping `ChatContent::Expiring` if present).
    pub fn unwrap_inner(&self) -> &ChatContent {
        match self {
            ChatContent::Expiring { inner, .. } => inner.unwrap_inner(),
            other => other,
        }
    }

    /// Returns the disappearing-message TTL in seconds if wrapped in `ChatContent::Expiring`.
    pub fn expiring_ttl_secs(&self) -> Option<u64> {
        match self {
            ChatContent::Expiring { ttl_secs, .. } => Some(*ttl_secs),
            _ => None,
        }
    }
}

/// Formats a disappearing-message duration compactly (e.g. `30s`, `5m`, `1h`, `24h`, `7d`).
pub fn format_ttl_label(ttl_secs: u64) -> String {
    if ttl_secs == 0 {
        return "0s".into();
    }
    if ttl_secs % 86_400 == 0 {
        let d = ttl_secs / 86_400;
        if d == 1 {
            "24h".into()
        } else {
            format!("{d}d")
        }
    } else if ttl_secs % 3_600 == 0 {
        format!("{}h", ttl_secs / 3_600)
    } else if ttl_secs % 60 == 0 {
        format!("{}m", ttl_secs / 60)
    } else if ttl_secs >= 86_400 {
        format!("{}d", (ttl_secs + 86_399) / 86_400)
    } else if ttl_secs >= 3_600 {
        format!("{}h", (ttl_secs + 3_599) / 3_600)
    } else if ttl_secs >= 60 {
        format!("{}m", (ttl_secs + 59) / 60)
    } else {
        format!("{ttl_secs}s")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DagMessage {
    pub msg_id: [u8; 32],
    pub group_id: [u8; 32],
    pub sender_pubkey: [u8; 32],
    pub hlc_ms: u64,
    pub hlc_counter: u16,
    pub parents: Vec<[u8; 32]>,
    pub content: ChatContent,
}

impl DagMessage {
    pub fn new(
        group_id: [u8; 32],
        sender_pubkey: [u8; 32],
        hlc_ms: u64,
        hlc_counter: u16,
        parents: Vec<[u8; 32]>,
        content: ChatContent,
    ) -> Result<Self> {
        let mut msg = Self {
            msg_id: [0u8; 32],
            group_id,
            sender_pubkey,
            hlc_ms,
            hlc_counter,
            parents,
            content,
        };
        msg.msg_id = msg.compute_msg_id()?;
        Ok(msg)
    }

    pub fn compute_msg_id(&self) -> Result<[u8; 32]> {
        let tuple = (
            b"silencecord-dag-msg-v1",
            &self.group_id,
            &self.sender_pubkey,
            self.hlc_ms,
            self.hlc_counter,
            &self.parents,
            &self.content,
        );
        let bytes = postcard::to_allocvec(&tuple)?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}

/// Outer framed packet exchanged over Tor v3 onion streams (or LocalTcp in dev mode).
/// Every sensitive message payload inside `HandshakeReq`, `HandshakeAcc`, `GroupJoinReq`,
/// `GroupJoinWelc`, and `MlsCiphertext` is encrypted/sealed before leaving the client.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WirePacket {
    /// Sealed-sender HandshakeRequest addressed to recipient's X25519 key.
    HandshakeReq(Vec<u8>),
    /// Sealed-sender HandshakeAccept addressed to requester's X25519 key.
    HandshakeAcc(Vec<u8>),
    /// Sealed-sender GroupJoinRequest addressed to group inviter's X25519 key.
    GroupJoinReq(Vec<u8>),
    /// Sealed-sender GroupJoinWelcome addressed to joiner's X25519 key.
    GroupJoinWelc(Vec<u8>),
    /// MLS PureCiphertext application or commit message.
    MlsCiphertext {
        group_id: [u8; 32],
        epoch: u64,
        payload: Vec<u8>,
    },
    /// Request missing encrypted envelopes from a peer in the group.
    DagSyncReq {
        group_id: [u8; 32],
        known_msg_ids: Vec<[u8; 32]>,
    },
    /// Encrypted envelopes returned during peer-assisted DAG sync.
    DagSyncResp {
        group_id: [u8; 32],
        mls_envelopes: Vec<Vec<u8>>,
    },
    /// Pull one raw encrypted SCMF chunk (64 KiB + 16 B tag) from a peer seeder.
    MediaChunkReq {
        media_id: [u8; 32],
        chunk_index: u32,
        chunk_size: u32,
    },
    MediaChunkResp {
        media_id: [u8; 32],
        chunk_index: u32,
        data: Option<Vec<u8>>,
    },
    /// Stream raw encrypted SCMF ciphertext starting at `offset` over a single persistent stream.
    MediaStreamReq {
        media_id: [u8; 32],
        offset: u64,
    },
    /// Optional local-dev / discovery lookup helper packet (used only if peer sends directly).
    Ping,
    Pong,
    /// Authenticated peer-to-peer presence check (zero presence leaked to Discord or relays).
    PresencePing {
        sender_pubkey: PublicIdentity,
        timestamp_ms: u64,
        signature: Vec<u8>,
    },
    /// Signed response to `PresencePing` (suppressed when Appear Offline is enabled).
    PresencePong {
        responder_pubkey: PublicIdentity,
        status: PresenceStatus,
        timestamp_ms: u64,
        signature: Vec<u8>,
    },
}

// ---- Federated Server-Scoped Ledger & Presence Types ----

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordGuildInfo {
    pub id: String,
    pub name: String,
    pub icon_hash: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresenceStatus {
    Online,
    Away,
    Offline,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerMemberEntry {
    pub discord_id: String,
    pub username: String,
    pub global_name: Option<String>,
    pub avatar_hash: Option<String>,
    pub card: DiscoveryCard,
    pub discoverable: bool,
    pub updated_at_ms: u64,
    pub ledger_signature: Vec<u8>,
}

impl LedgerMemberEntry {
    pub fn display_name(&self) -> &str {
        self.global_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.username)
    }

    pub fn display_handle(&self) -> String {
        format!("@{}", self.username)
    }

    fn signable_bytes(&self) -> Result<Vec<u8>> {
        let tuple = (
            b"silencecord-ledger-entry-v1",
            &self.discord_id,
            &self.username,
            &self.global_name,
            &self.avatar_hash,
            &self.card,
            self.discoverable,
            self.updated_at_ms,
        );
        Ok(postcard::to_allocvec(&tuple)?)
    }

    pub fn sign(&mut self, bot_keys: &IdentityKeys) -> Result<()> {
        let msg = self.signable_bytes()?;
        self.ledger_signature = bot_keys.sign(&msg);
        Ok(())
    }

    pub fn verify(&self, bot_pub: &PublicIdentity) -> Result<()> {
        let msg = self.signable_bytes()?;
        bot_pub
            .verify_signature(&msg, &self.ledger_signature)
            .map_err(|_| ProtocolError::InvalidSignature)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerGuildDirectory {
    pub guild_id: String,
    pub guild_name: String,
    pub guild_icon_hash: Option<String>,
    pub members: Vec<LedgerMemberEntry>,
    pub synced_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LedgerRequest {
    Register {
        oauth_access_token: String,
        card: DiscoveryCard,
        discoverable: bool,
        timestamp_ms: u64,
        signature: Vec<u8>,
    },
    SetDiscoverable {
        pub_identity: PublicIdentity,
        discoverable: bool,
        timestamp_ms: u64,
        signature: Vec<u8>,
    },
    FetchDirectory {
        oauth_access_token: Option<String>,
        pub_identity: PublicIdentity,
        guild_ids: Vec<String>,
        timestamp_ms: u64,
        signature: Vec<u8>,
    },
    DevRegisterMock {
        discord_id: String,
        username: String,
        global_name: Option<String>,
        guild_ids: Vec<String>,
        card: DiscoveryCard,
        discoverable: bool,
        timestamp_ms: u64,
        signature: Vec<u8>,
    },
    Ping,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LedgerResponse {
    Registered {
        discord_id: String,
        username: String,
        guild_count: usize,
        bot_pubkey: PublicIdentity,
        official_server_invite: Option<String>,
        bot_invite_url: Option<String>,
    },
    Directory {
        directories: Vec<LedgerGuildDirectory>,
        bot_pubkey: PublicIdentity,
        official_server_invite: Option<String>,
        bot_invite_url: Option<String>,
    },
    Ok,
    Pong {
        bot_pubkey: PublicIdentity,
        timestamp_ms: u64,
    },
    Error(String),
}

fn ledger_auth_bytes(
    action: &str,
    ed25519_pub: &[u8; 32],
    context: &[u8],
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"silencecord-ledger-auth-v1");
    hasher.update(action.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(ed25519_pub);
    hasher.update(context);
    hasher.update(&timestamp_ms.to_be_bytes());
    hasher.finalize().as_bytes().to_vec()
}

pub fn sign_ledger_auth(
    keys: &IdentityKeys,
    action: &str,
    context: &[u8],
    timestamp_ms: u64,
) -> Vec<u8> {
    let msg = ledger_auth_bytes(
        action,
        &keys.public_identity().ed25519_pub,
        context,
        timestamp_ms,
    );
    keys.sign(&msg)
}

pub fn verify_ledger_auth(
    pub_id: &PublicIdentity,
    action: &str,
    context: &[u8],
    timestamp_ms: u64,
    signature: &[u8],
) -> Result<()> {
    let msg = ledger_auth_bytes(action, &pub_id.ed25519_pub, context, timestamp_ms);
    pub_id
        .verify_signature(&msg, signature)
        .map_err(|_| ProtocolError::InvalidSignature)
}

fn presence_auth_bytes(
    kind: &str,
    ed25519_pub: &[u8; 32],
    status: Option<PresenceStatus>,
    timestamp_ms: u64,
) -> Vec<u8> {
    let status_byte = match status {
        None => 0u8,
        Some(PresenceStatus::Online) => 1u8,
        Some(PresenceStatus::Away) => 2u8,
        Some(PresenceStatus::Offline) => 3u8,
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"silencecord-presence-v1");
    hasher.update(kind.as_bytes());
    hasher.update(&[0u8, status_byte]);
    hasher.update(ed25519_pub);
    hasher.update(&timestamp_ms.to_be_bytes());
    hasher.finalize().as_bytes().to_vec()
}

pub fn sign_presence(
    keys: &IdentityKeys,
    kind: &str,
    status: Option<PresenceStatus>,
    timestamp_ms: u64,
) -> Vec<u8> {
    let msg = presence_auth_bytes(
        kind,
        &keys.public_identity().ed25519_pub,
        status,
        timestamp_ms,
    );
    keys.sign(&msg)
}

pub fn verify_presence(
    pub_id: &PublicIdentity,
    kind: &str,
    status: Option<PresenceStatus>,
    timestamp_ms: u64,
    signature: &[u8],
) -> Result<()> {
    let msg = presence_auth_bytes(kind, &pub_id.ed25519_pub, status, timestamp_ms);
    pub_id
        .verify_signature(&msg, signature)
        .map_err(|_| ProtocolError::InvalidSignature)
}
