use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use futures::future::join_all;
use silence_crypto::{
    encrypt_bytes, open_sealed, seal_to_recipient, DecryptingReader, IdentityKeys, MlsEngine,
    ProcessedMlsMessage, PublicIdentity, DEFAULT_CHUNK_SIZE,
};
use silence_media::{extract_urls, fetch_private_embed, guess_mime, strip_exif_and_prepare, InMemoryVideoPlayer};
use silence_protocol::{
    current_timestamp_ms, decode_contact_uri, decode_invite_uri, encode_contact_uri,
    encode_invite_uri, order_dag_messages, pack_payload, sign_presence, unpack_payload,
    verify_presence, ChatContent, ContactLink, DagMessage, DiscordProfile, DiscoveryCard,
    GroupInviteProposal, GroupJoinRequest, GroupJoinWelcome, GroupMetadata, HandshakeAccept,
    HandshakeRequest, HybridLogicalClock, InviteLink, LedgerGuildDirectory, LedgerResponse,
    MediaPointer, PresenceStatus, WirePacket,
};
use silence_storage::{
    ContactRecord, DeliveryState, EncryptedStore, GroupMemberRecord, GroupRecord,
    HandshakeRequestRecord, InviteTokenRecord, LocalProfile, RequestDirection, RequestStatus,
    StoredMessage,
};
use tokio::sync::{broadcast, Mutex, RwLock};

use crate::{
    BlindRelayClient, ConnectionLog, LedgerClient, NetError, NetStatus, Result, Transport,
    DEFAULT_LEDGER_ADDR, DEFAULT_OFFICIAL_SERVER_INVITE,
};

/// Maximum encrypted SCMF payload size inlined directly inside an MLS message (~48 KiB).
const INLINE_MEDIA_LIMIT: usize = 48 * 1024;
const PRESENCE_STALE_MS: u64 = 120_000;
const PRESENCE_MAX_SKEW_MS: u64 = 5 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerPresenceInfo {
    pub status: PresenceStatus,
    pub last_seen_ms: u64,
}

#[derive(Clone, Debug)]
pub enum NodeEvent {
    StateChanged,
    NewMessage { group_id: [u8; 32] },
    NewRequest,
    NetStatusChanged(NetStatus),
    Toast(String),
}

struct NodeInner {
    identity: IdentityKeys,
    mls: MlsEngine,
    store: EncryptedStore,
    profile: LocalProfile,
    hlc: HybridLogicalClock,
    /// Tracks pending outgoing handshake requests so we know the peer's X25519 key if needed.
    pending_group_joins: HashMap<[u8; 32], [u8; 32]>,
}

impl NodeInner {
    fn persist_mls(&self) -> Result<()> {
        let snap = self.mls.export_snapshot()?;
        self.store.save_mls_snapshot(&snap)?;
        Ok(())
    }

    fn build_card(&self, onion_addr: &str) -> Result<DiscoveryCard> {
        let kp = self.mls.generate_key_package()?;
        self.persist_mls()?;
        let card = DiscoveryCard::create_signed(
            &self.identity,
            self.profile.discord_profile.clone(),
            onion_addr.to_string(),
            kp,
            current_timestamp_ms(),
        )?;
        Ok(card)
    }
}

fn normalize_addrs(addrs: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in addrs {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// High-level SilenceCord node orchestrator combining IdentityKeys, MLS (RFC 9420),
/// AEAD-encrypted SQLite persistence, Tor/Local transport, and Zero-Hardware Blind Relays.
pub struct SilenceNode {
    inner: Arc<Mutex<NodeInner>>,
    transport: Arc<dyn Transport>,
    relay: Arc<Mutex<BlindRelayClient>>,
    ledger_client: Arc<RwLock<LedgerClient>>,
    ledger_directories: Arc<RwLock<Vec<LedgerGuildDirectory>>>,
    peer_presence: Arc<RwLock<HashMap<[u8; 32], PeerPresenceInfo>>>,
    media_progress: Arc<RwLock<HashMap<[u8; 32], (Arc<std::sync::atomic::AtomicU64>, u64)>>>,
    official_server_invite: Arc<RwLock<Option<String>>>,
    bot_invite_url: Arc<RwLock<Option<String>>>,
    pending_purged_media: Arc<RwLock<Vec<[u8; 32]>>>,
    events_tx: broadcast::Sender<NodeEvent>,
    http: reqwest::Client,
}

impl SilenceNode {
    pub async fn start(
        identity: IdentityKeys,
        store: EncryptedStore,
        transport: Arc<dyn Transport>,
        relay: BlindRelayClient,
        initial_discord_profile: Option<DiscordProfile>,
    ) -> Result<Arc<Self>> {
        let mut profile = store.load_profile()?.unwrap_or_default();
        let mut relay = relay;
        let mut dirty = false;
        let legacy_default = [
            "wss://relay.damus.io",
            "wss://nos.lol",
            "wss://relay.primal.net",
        ];
        if profile.relays.len() == legacy_default.len()
            && profile
                .relays
                .iter()
                .zip(legacy_default.iter())
                .all(|(a, b)| a == b)
        {
            profile.relays = LocalProfile::default().relays;
            relay.set_relays(profile.relays.clone());
            dirty = true;
        }
        let normalized_ledgers = normalize_addrs(profile.ledger_addrs.clone());
        if normalized_ledgers != profile.ledger_addrs {
            profile.ledger_addrs = normalized_ledgers;
            dirty = true;
        }
        if let Some(default_addr) = DEFAULT_LEDGER_ADDR {
            let trimmed = default_addr.trim();
            let can_reach =
                !LedgerClient::is_onion_addr(trimmed) || transport.tor_client().is_some();
            if !trimmed.is_empty()
                && can_reach
                && !profile.ledger_addrs.iter().any(|a| a == trimmed)
            {
                profile.ledger_addrs.insert(0, trimmed.to_string());
                dirty = true;
            }
        }
        if profile.official_server_invite.trim().is_empty() {
            if let Some(default_inv) = DEFAULT_OFFICIAL_SERVER_INVITE {
                profile.official_server_invite = default_inv.trim().to_string();
                dirty = true;
            }
        }
        if initial_discord_profile.is_some() {
            profile.discord_profile = initial_discord_profile;
            dirty = true;
        }
        if dirty {
            store.save_profile(&profile)?;
        }

        let initial_official_invite = {
            let trimmed = profile.official_server_invite.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };

        let group_ids = store.list_all_group_ids()?;
        let mls = match store.load_mls_snapshot()? {
            Some(snap) if !snap.is_empty() => {
                MlsEngine::restore(&identity, &snap, &group_ids)
                    .or_else(|_| MlsEngine::new(&identity))?
            }
            _ => MlsEngine::new(&identity)?,
        };
        let snap = mls.export_snapshot()?;
        store.save_mls_snapshot(&snap)?;

        // One-time cleanup: mark any orphaned Pending requests for already-connected contacts as Accepted.
        if let Ok(reqs) = store.list_requests() {
            for mut req in reqs {
                if req.status == RequestStatus::Pending
                    && store
                        .get_contact(&req.peer_card.pub_identity.ed25519_pub)
                        .ok()
                        .flatten()
                        .is_some()
                {
                    req.status = RequestStatus::Accepted;
                    let _ = store.upsert_request(&req);
                }
            }
        }
        // Purge any messages that expired while the app was closed.
        let _ = store.purge_expired_messages(current_timestamp_ms());
        transport.set_media_blobs_dir(store.blobs_dir().to_path_buf());

        let ledger_client = LedgerClient::new(transport.tor_client(), ConnectionLog::new());
        let (events_tx, _) = broadcast::channel(256);
        let node = Arc::new(Self {
            inner: Arc::new(Mutex::new(NodeInner {
                identity,
                mls,
                store,
                profile,
                hlc: HybridLogicalClock::new(current_timestamp_ms()),
                pending_group_joins: HashMap::new(),
            })),
            transport,
            relay: Arc::new(Mutex::new(relay)),
            ledger_client: Arc::new(RwLock::new(ledger_client)),
            ledger_directories: Arc::new(RwLock::new(Vec::new())),
            peer_presence: Arc::new(RwLock::new(HashMap::new())),
            media_progress: Arc::new(RwLock::new(HashMap::new())),
            official_server_invite: Arc::new(RwLock::new(initial_official_invite)),
            bot_invite_url: Arc::new(RwLock::new(None)),
            pending_purged_media: Arc::new(RwLock::new(Vec::new())),
            events_tx,
            http: reqwest::Client::new(),
        });

        // Start incoming packet dispatcher
        if let Some(mut rx) = node.transport.take_incoming() {
            let node_c = Arc::clone(&node);
            tokio::spawn(async move {
                while let Some((pkt, reply_tx)) = rx.recv().await {
                    let resp = node_c.handle_incoming_packet(pkt).await;
                    if let (Some(tx), Some(r)) = (reply_tx, resp) {
                        let _ = tx.send(r);
                    }
                }
            });
        }

        // Background sweeper for disappearing messages & encrypted media blobs.
        {
            let weak_node = Arc::downgrade(&node);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let Some(n) = weak_node.upgrade() else {
                        break;
                    };
                    let _ = n.purge_expired_messages().await;
                }
            });
        }

        Ok(node)
    }

    pub async fn set_connection_log(&self, conn_log: ConnectionLog) {
        self.ledger_client.write().await.set_connection_log(conn_log);
    }

    pub async fn add_ledger_addr(&self, addr: String) -> Result<()> {
        let trimmed = addr.trim().to_string();
        if trimmed.is_empty() {
            return Ok(());
        }
        let mut inner = self.inner.lock().await;
        if !inner.profile.ledger_addrs.iter().any(|a| a == &trimmed) {
            inner.profile.ledger_addrs.push(trimmed);
            inner.store.save_profile(&inner.profile)?;
        }
        drop(inner);
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    pub async fn set_ledger_addrs(&self, addrs: Vec<String>) -> Result<()> {
        let normalized = normalize_addrs(addrs);
        let mut inner = self.inner.lock().await;
        inner.profile.ledger_addrs = normalized;
        inner.store.save_profile(&inner.profile)?;
        drop(inner);
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    pub async fn set_ledger_addr(&self, addr: String) -> Result<()> {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            self.set_ledger_addrs(Vec::new()).await
        } else {
            self.set_ledger_addrs(vec![trimmed.to_string()]).await
        }
    }

    pub fn spawn_background_relay_sync(self: &Arc<Self>) {
        // Blind relay publish & poll loop
        let node_c = Arc::clone(self);
        tokio::spawn(async move {
            let _ = node_c.publish_my_discovery_card().await;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(45));
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = node_c.poll_blind_mailboxes().await;
            }
        });

        // Direct P2P Tor presence ping loop (zero presence leaked to Discord/relays)
        let node_p = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            let _ = node_p.ping_all_contacts().await;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(45));
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = node_p.ping_all_contacts().await;
            }
        });

        // Server-scoped ledger directory refresh loop
        let node_l = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            let _ = node_l.refresh_ledger_directory().await;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = node_l.refresh_ledger_directory().await;
            }
        });
    }

    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.events_tx.subscribe()
    }

    pub fn my_address(&self) -> String {
        self.transport.my_address()
    }

    pub fn net_status(&self) -> NetStatus {
        self.transport.status()
    }

    pub async fn public_identity(&self) -> PublicIdentity {
        self.inner.lock().await.identity.public_identity()
    }

    pub async fn profile(&self) -> LocalProfile {
        self.inner.lock().await.profile.clone()
    }

    pub async fn my_contact_uri(&self) -> Result<String> {
        let inner = self.inner.lock().await;
        let link = ContactLink {
            pub_identity: inner.identity.public_identity(),
            onion_addr: self.transport.my_address(),
            display_handle: inner
                .profile
                .discord_profile
                .as_ref()
                .map(|p| p.username.clone()),
        };
        Ok(encode_contact_uri(&link)?)
    }

    pub async fn update_profile_settings(
        &self,
        discoverable: bool,
        appear_offline: bool,
        ledger_addrs: Vec<String>,
        relays: Vec<String>,
        client_id: String,
    ) -> Result<()> {
        let clean_ledgers = normalize_addrs(ledger_addrs);
        let (prev_discoverable, prev_ledgers, keys_pub_clone) = {
            let mut inner = self.inner.lock().await;
            let prev_disc = inner.profile.discoverable_by_handle;
            let prev_l = inner.profile.ledger_addrs.clone();
            inner.profile.discoverable_by_handle = discoverable;
            inner.profile.appear_offline = appear_offline;
            inner.profile.ledger_addrs = clean_ledgers.clone();
            inner.profile.relays = relays.clone();
            inner.profile.discord_client_id = client_id;
            inner.store.save_profile(&inner.profile)?;
            let seed = *inner.identity.seed();
            (prev_disc, prev_l, IdentityKeys::from_seed(seed))
        };
        self.relay.lock().await.set_relays(relays);

        if !clean_ledgers.is_empty() && prev_discoverable != discoverable {
            let lc = self.ledger_client.read().await.clone();
            let futs = clean_ledgers.iter().map(|addr| {
                let lc_c = lc.clone();
                let addr_c = addr.clone();
                let keys_c = IdentityKeys::from_seed(*keys_pub_clone.seed());
                async move { lc_c.set_discoverable(&addr_c, &keys_c, discoverable).await }
            });
            let _ = join_all(futs).await;
        }
        if discoverable {
            let _ = self.publish_my_discovery_card().await;
        }
        if clean_ledgers != prev_ledgers {
            let _ = self.refresh_ledger_directory().await;
        }
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    // ---- Federated Server-Scoped Ledger ----
    pub async fn register_with_ledger(&self, oauth_access_token: Option<String>) -> Result<()> {
        let Some(token) = oauth_access_token.filter(|t| !t.trim().is_empty()) else {
            return Ok(());
        };
        let (ledger_addrs, discoverable, keys, card) = {
            let inner = self.inner.lock().await;
            let addrs = normalize_addrs(inner.profile.ledger_addrs.clone());
            if addrs.is_empty() {
                return Ok(());
            }
            let card = inner.build_card(&self.transport.my_address())?;
            let keys = IdentityKeys::from_seed(*inner.identity.seed());
            (addrs, inner.profile.discoverable_by_handle, keys, card)
        };

        let lc = self.ledger_client.read().await.clone();
        let delays = [0u64, 5, 15];
        let mut last_err: Option<NetError> = None;

        for (attempt, delay_secs) in delays.iter().enumerate() {
            if *delay_secs > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(*delay_secs)).await;
            }
            let futs = ledger_addrs.iter().map(|addr| {
                let lc_c = lc.clone();
                let addr_c = addr.clone();
                let keys_c = IdentityKeys::from_seed(*keys.seed());
                let tok_c = token.clone();
                let card_c = card.clone();
                async move {
                    lc_c.register(&addr_c, &keys_c, tok_c, card_c, discoverable)
                        .await
                }
            });
            let results = join_all(futs).await;

            let mut ok_ledgers = 0usize;
            let mut total_guilds = 0usize;
            for res in results {
                match res {
                    Ok(LedgerResponse::Registered {
                        official_server_invite,
                        bot_invite_url,
                        guild_count,
                        ..
                    }) => {
                        ok_ledgers += 1;
                        total_guilds += guild_count;
                        if official_server_invite.is_some() {
                            *self.official_server_invite.write().await = official_server_invite;
                        }
                        if bot_invite_url.is_some() {
                            *self.bot_invite_url.write().await = bot_invite_url;
                        }
                    }
                    Ok(LedgerResponse::Error(e)) => last_err = Some(NetError::Transport(e)),
                    Ok(other) => {
                        last_err = Some(NetError::Transport(format!(
                            "unexpected ledger reply: {other:?}"
                        )));
                    }
                    Err(e) => last_err = Some(e),
                }
            }

            if ok_ledgers > 0 {
                let _ = self.events_tx.send(NodeEvent::Toast(format!(
                    "Synced with {ok_ledgers} ledger bot(s) ({total_guilds} server(s))"
                )));
                let _ = self.refresh_ledger_directory().await;
                return Ok(());
            }
            if attempt + 1 < delays.len() {
                tracing::info!(
                    "Ledger registration attempt {} failed; retrying in {}s",
                    attempt + 1,
                    delays[attempt + 1]
                );
            }
        }

        Err(last_err.unwrap_or_else(|| NetError::Transport("No ledger responded".into())))
    }

    pub async fn dev_register_with_mock_ledger(
        &self,
        ledger_addr: &str,
        discord_id: &str,
        username: &str,
        global_name: Option<String>,
        guild_ids: Vec<String>,
    ) -> Result<()> {
        let addr = ledger_addr.trim().to_string();
        if addr.is_empty() {
            return Err(NetError::InvalidState("No ledger address configured".into()));
        }
        let (discoverable, keys, card) = {
            let inner = self.inner.lock().await;
            let card = inner.build_card(&self.transport.my_address())?;
            let keys = IdentityKeys::from_seed(*inner.identity.seed());
            (inner.profile.discoverable_by_handle, keys, card)
        };
        let lc = self.ledger_client.read().await.clone();
        match lc
            .dev_register_mock(
                &addr,
                &keys,
                discord_id.to_string(),
                username.to_string(),
                global_name,
                guild_ids,
                card,
                discoverable,
            )
            .await?
        {
            LedgerResponse::Registered { .. } => Ok(()),
            LedgerResponse::Error(e) => Err(NetError::Transport(e)),
            other => Err(NetError::Transport(format!("unexpected ledger reply: {other:?}"))),
        }
    }

    pub async fn refresh_ledger_directory(&self) -> Result<Vec<LedgerGuildDirectory>> {
        let (ledger_addrs, keys) = {
            let inner = self.inner.lock().await;
            let addrs = normalize_addrs(inner.profile.ledger_addrs.clone());
            if addrs.is_empty() {
                drop(inner);
                self.ledger_directories.write().await.clear();
                let _ = self.events_tx.send(NodeEvent::StateChanged);
                return Ok(Vec::new());
            }
            (addrs, IdentityKeys::from_seed(*inner.identity.seed()))
        };

        let lc = self.ledger_client.read().await.clone();
        let futs = ledger_addrs.into_iter().map(|addr| {
            let lc_c = lc.clone();
            let keys_c = IdentityKeys::from_seed(*keys.seed());
            async move { lc_c.fetch_directory(&addr, &keys_c, None, vec![]).await }
        });
        let results = join_all(futs).await;

        let mut ok_count = 0usize;
        let mut last_err: Option<NetError> = None;
        let mut merged_guilds: HashMap<String, LedgerGuildDirectory> = HashMap::new();

        for res in results {
            match res {
                Ok(LedgerResponse::Directory {
                    directories,
                    bot_pubkey,
                    official_server_invite,
                    bot_invite_url,
                }) => {
                    ok_count += 1;
                    if official_server_invite.is_some() {
                        *self.official_server_invite.write().await = official_server_invite;
                    }
                    if bot_invite_url.is_some() {
                        *self.bot_invite_url.write().await = bot_invite_url;
                    }
                    for dir in directories {
                        let verified_members = dir.members.into_iter().filter(|m| {
                            m.verify(&bot_pubkey).is_ok() && m.card.verify().is_ok()
                        });
                        let entry = merged_guilds
                            .entry(dir.guild_id.clone())
                            .or_insert_with(|| LedgerGuildDirectory {
                                guild_id: dir.guild_id.clone(),
                                guild_name: dir.guild_name.clone(),
                                guild_icon_hash: dir.guild_icon_hash.clone(),
                                members: Vec::new(),
                                synced_at_ms: dir.synced_at_ms,
                            });
                        if dir.synced_at_ms > entry.synced_at_ms {
                            entry.synced_at_ms = dir.synced_at_ms;
                            entry.guild_name = dir.guild_name;
                            entry.guild_icon_hash = dir.guild_icon_hash;
                        }
                        for member in verified_members {
                            if let Some(existing) = entry
                                .members
                                .iter_mut()
                                .find(|m| m.discord_id == member.discord_id)
                            {
                                if member.updated_at_ms > existing.updated_at_ms {
                                    *existing = member;
                                }
                            } else {
                                entry.members.push(member);
                            }
                        }
                    }
                }
                Ok(LedgerResponse::Error(e)) => last_err = Some(NetError::Transport(e)),
                Ok(other) => {
                    last_err = Some(NetError::Transport(format!("unexpected ledger reply: {other:?}")));
                }
                Err(e) => last_err = Some(e),
            }
        }

        if ok_count > 0 {
            let mut merged_list: Vec<LedgerGuildDirectory> = merged_guilds
                .into_values()
                .map(|mut d| {
                    d.members
                        .sort_by_key(|m| m.display_name().to_lowercase());
                    d
                })
                .collect();
            merged_list.sort_by(|a, b| {
                a.guild_name
                    .to_lowercase()
                    .cmp(&b.guild_name.to_lowercase())
            });
            *self.ledger_directories.write().await = merged_list.clone();
            let _ = self.events_tx.send(NodeEvent::StateChanged);
            Ok(merged_list)
        } else {
            Err(last_err.unwrap_or_else(|| NetError::Transport("No ledger responded".into())))
        }
    }

    pub async fn list_ledger_directories(&self) -> Vec<LedgerGuildDirectory> {
        self.ledger_directories.read().await.clone()
    }

    pub async fn ledger_links(&self) -> (Option<String>, Option<String>) {
        (
            self.official_server_invite.read().await.clone(),
            self.bot_invite_url.read().await.clone(),
        )
    }

    // ---- Authenticated Direct P2P Presence ----
    pub async fn peer_presence_map(&self) -> HashMap<[u8; 32], PeerPresenceInfo> {
        let now = current_timestamp_ms();
        self.peer_presence
            .read()
            .await
            .iter()
            .map(|(pk, info)| {
                let effective = if now.saturating_sub(info.last_seen_ms) > PRESENCE_STALE_MS {
                    PeerPresenceInfo {
                        status: PresenceStatus::Offline,
                        last_seen_ms: info.last_seen_ms,
                    }
                } else {
                    *info
                };
                (*pk, effective)
            })
            .collect()
    }

    pub async fn ping_all_contacts(&self) -> Result<()> {
        let (appear_offline, ping_pkt, contacts) = {
            let inner = self.inner.lock().await;
            let appear_offline = inner.profile.appear_offline;
            let now = current_timestamp_ms();
            let sig = sign_presence(&inner.identity, "ping", None, now);
            let pkt = WirePacket::PresencePing {
                sender_pubkey: inner.identity.public_identity(),
                timestamp_ms: now,
                signature: sig,
            };
            let contacts = inner.store.list_contacts().unwrap_or_default();
            (appear_offline, pkt, contacts)
        };

        if appear_offline || contacts.is_empty() {
            return Ok(());
        }

        let transport = Arc::clone(&self.transport);
        let futures = contacts.into_iter().map(|c| {
            let t = Arc::clone(&transport);
            let p = ping_pkt.clone();
            async move {
                let is_onion = c.onion_addr.to_ascii_lowercase().contains(".onion");
                let timeout = if is_onion {
                    std::time::Duration::from_secs(15)
                } else {
                    std::time::Duration::from_secs(3)
                };
                let resp = tokio::time::timeout(timeout, t.request_packet(&c.onion_addr, &p))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .flatten();
                (c.pub_identity, resp)
            }
        });

        let results = join_all(futures).await;
        let now = current_timestamp_ms();
        let mut changed = false;
        {
            let mut map = self.peer_presence.write().await;
            for (expected_pub, resp) in results {
                let key = expected_pub.ed25519_pub;
                let prev_status = map.get(&key).map(|i| i.status);
                let new_status = match resp {
                    Some(WirePacket::PresencePong {
                        responder_pubkey,
                        status,
                        timestamp_ms,
                        signature,
                    }) if responder_pubkey == expected_pub
                        && now.abs_diff(timestamp_ms) <= PRESENCE_MAX_SKEW_MS
                        && verify_presence(
                            &responder_pubkey,
                            "pong",
                            Some(status),
                            timestamp_ms,
                            &signature,
                        )
                        .is_ok() =>
                    {
                        map.insert(
                            key,
                            PeerPresenceInfo {
                                status,
                                last_seen_ms: now,
                            },
                        );
                        status
                    }
                    _ => {
                        let last = map.get(&key).map(|i| i.last_seen_ms).unwrap_or(0);
                        map.insert(
                            key,
                            PeerPresenceInfo {
                                status: PresenceStatus::Offline,
                                last_seen_ms: last,
                            },
                        );
                        PresenceStatus::Offline
                    }
                };
                if prev_status != Some(new_status) {
                    changed = true;
                }
            }
        }
        if changed {
            let _ = self.events_tx.send(NodeEvent::StateChanged);
        }
        Ok(())
    }

    pub async fn publish_my_discovery_card(&self) -> Result<()> {
        let (handle, card) = {
            let inner = self.inner.lock().await;
            if !inner.profile.discoverable_by_handle {
                return Ok(());
            }
            let Some(p) = &inner.profile.discord_profile else {
                return Ok(());
            };
            let card = inner.build_card(&self.transport.my_address())?;
            (p.username.clone(), card)
        };
        let relay = self.relay.lock().await.clone();
        let _ = relay.publish_discovery_card(&handle, &card).await;
        Ok(())
    }

    // ---- Queries ----
    pub async fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        Ok(self.inner.lock().await.store.list_contacts()?)
    }

    pub async fn list_requests(&self) -> Result<Vec<HandshakeRequestRecord>> {
        Ok(self.inner.lock().await.store.list_requests()?)
    }

    pub async fn list_groups(&self) -> Result<Vec<GroupRecord>> {
        Ok(self.inner.lock().await.store.list_groups()?)
    }

    pub async fn get_group(&self, group_id: &[u8; 32]) -> Result<Option<GroupRecord>> {
        Ok(self.inner.lock().await.store.get_group(group_id)?)
    }

    pub async fn list_ordered_messages(&self, group_id: &[u8; 32]) -> Result<Vec<StoredMessage>> {
        let stored = self.inner.lock().await.store.list_messages(group_id)?;
        let by_id: HashMap<[u8; 32], DeliveryState> = stored
            .iter()
            .map(|s| (s.msg.msg_id, s.delivery.clone()))
            .collect();
        let raw_msgs: Vec<DagMessage> = stored.into_iter().map(|s| s.msg).collect();
        let ordered = order_dag_messages(&raw_msgs);
        Ok(ordered
            .into_iter()
            .map(|msg| {
                let delivery = by_id
                    .get(&msg.msg_id)
                    .cloned()
                    .unwrap_or(DeliveryState::Received);
                StoredMessage { msg, delivery }
            })
            .collect())
    }

    pub async fn load_media_blob(&self, media_id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(self.inner.lock().await.store.load_media_blob_bytes(media_id)?)
    }

    pub async fn has_media_blob(&self, media_id: &[u8; 32]) -> bool {
        self.inner.lock().await.store.has_media_blob(media_id)
    }

    // ---- Handshake ("Begin Private Chat") ----
    pub async fn start_handshake_by_uri(&self, uri: &str, intro: &str) -> Result<HandshakeRequestRecord> {
        let link = decode_contact_uri(uri)?;
        self.send_handshake_to_target(
            link.pub_identity,
            link.onion_addr,
            link.display_handle.map(|u| DiscordProfile {
                discord_id: String::new(),
                username: u,
                global_name: None,
                avatar_hash: None,
            }),
            intro,
        )
        .await
    }

    pub async fn start_handshake_from_card(
        &self,
        card: DiscoveryCard,
        intro: &str,
    ) -> Result<HandshakeRequestRecord> {
        card.verify()?;
        self.send_handshake_to_target(card.pub_identity, card.onion_addr, card.profile, intro)
            .await
    }

    pub async fn start_handshake_by_handle(&self, handle: &str, intro: &str) -> Result<HandshakeRequestRecord> {
        let relay = self.relay.lock().await.clone();
        let card = relay
            .lookup_discovery_card(handle)
            .await?
            .ok_or_else(|| {
                NetError::NotFound(format!(
                    "No discoverable SilenceCord user found for '{handle}'. Share your Contact Link instead!"
                ))
            })?;
        self.send_handshake_to_target(card.pub_identity, card.onion_addr, card.profile, intro)
            .await
    }

    async fn send_handshake_to_target(
        &self,
        target_id: PublicIdentity,
        target_addr: String,
        target_profile: Option<DiscordProfile>,
        intro: &str,
    ) -> Result<HandshakeRequestRecord> {
        let (request_id, sealed, out_record) = {
            let inner = self.inner.lock().await;
            let my_pub = inner.identity.public_identity();
            if target_id == my_pub {
                return Err(NetError::InvalidState("Cannot start a chat with yourself".into()));
            }
            if inner.store.get_contact(&target_id.ed25519_pub)?.is_some() {
                return Err(NetError::InvalidState(
                    "You are already connected with this contact — open their DM!".into(),
                ));
            }
            let existing_reqs = inner.store.list_requests()?;
            if existing_reqs.iter().any(|r| {
                r.peer_card.pub_identity == target_id
                    && r.direction == RequestDirection::Incoming
                    && r.status == RequestStatus::Pending
            }) {
                return Err(NetError::InvalidState(
                    "This contact already sent you a pending request — click Accept in Requests!"
                        .into(),
                ));
            }
            let existing_outgoing = existing_reqs.into_iter().find(|r| {
                r.peer_card.pub_identity == target_id
                    && r.direction == RequestDirection::Outgoing
                    && r.status == RequestStatus::Pending
            });
            let sender_card = inner.build_card(&self.transport.my_address())?;
            let request_id = if let Some(prev) = existing_outgoing {
                prev.request_id
            } else {
                let mut id = [0u8; 16];
                getrandom::fill(&mut id).map_err(|e| NetError::Transport(e.to_string()))?;
                id
            };
            let req = HandshakeRequest {
                request_id,
                sender_card: sender_card.clone(),
                intro_message: intro.trim().to_string(),
            };
            let packed = pack_payload(&req)?;
            let sealed = seal_to_recipient(&target_id.x25519_pub, &packed)?;

            let peer_card = DiscoveryCard {
                profile: target_profile,
                pub_identity: target_id.clone(),
                onion_addr: target_addr.clone(),
                key_package: Vec::new(),
                created_at_ms: current_timestamp_ms(),
                signature: Vec::new(),
            };
            let rec = HandshakeRequestRecord {
                request_id,
                direction: RequestDirection::Outgoing,
                status: RequestStatus::Pending,
                peer_card,
                intro_message: intro.trim().to_string(),
                created_at_ms: current_timestamp_ms(),
            };
            inner.store.upsert_request(&rec)?;
            (request_id, sealed, rec)
        };

        let pkt = WirePacket::HandshakeReq(sealed.clone());
        if self.transport.send_packet(&target_addr, &pkt).await.is_err() {
            // Peer offline — drop sealed envelope into peer's blind mailbox over Tor!
            let mb = DiscoveryCard::personal_mailbox_id(&target_id.ed25519_pub);
            let env = pack_payload(&pkt)?;
            let relay = self.relay.lock().await.clone();
            let _ = relay.push_sealed_envelope(&mb, &env).await;
            let _ = self.events_tx.send(NodeEvent::Toast(
                "Peer offline — handshake queued in blind Tor mailbox".into(),
            ));
        }

        let _ = request_id;
        let _ = self.events_tx.send(NodeEvent::NewRequest);
        Ok(out_record)
    }

    pub async fn accept_handshake(&self, request_id: &[u8; 16]) -> Result<[u8; 32]> {
        let (dm_group_id, target_addr, target_ed, sealed_acc) = {
            let mut inner = self.inner.lock().await;
            let mut req = inner
                .store
                .get_request(request_id)?
                .ok_or_else(|| NetError::NotFound("request not found".into()))?;
            if req.direction != RequestDirection::Incoming || req.status != RequestStatus::Pending {
                return Err(NetError::InvalidState("request is not pending incoming".into()));
            }
            req.peer_card.verify()?;

            let mut dm_group_id = [0u8; 32];
            getrandom::fill(&mut dm_group_id).map_err(|e| NetError::Transport(e.to_string()))?;

            inner.mls.create_group(dm_group_id)?;
            let add = inner
                .mls
                .add_members(&dm_group_id, &[req.peer_card.key_package.clone()])?;
            inner.persist_mls()?;

            let my_id = inner.identity.public_identity();
            let contact = ContactRecord {
                pub_identity: req.peer_card.pub_identity.clone(),
                profile: req.peer_card.profile.clone(),
                onion_addr: req.peer_card.onion_addr.clone(),
                dm_group_id,
                tofu_verified: true,
                key_warning: None,
                last_seen_ms: current_timestamp_ms(),
            };
            inner.store.upsert_contact(&contact)?;

            let group_name = contact.display_name();
            let group = GroupRecord {
                metadata: GroupMetadata {
                    group_id: dm_group_id,
                    name: group_name,
                    icon_png: None,
                    created_by: my_id.ed25519_pub,
                    is_dm: true,
                },
                members: vec![
                    GroupMemberRecord {
                        pub_identity: my_id.clone(),
                        profile: inner.profile.discord_profile.clone(),
                        onion_addr: self.transport.my_address(),
                    },
                    GroupMemberRecord {
                        pub_identity: req.peer_card.pub_identity.clone(),
                        profile: req.peer_card.profile.clone(),
                        onion_addr: req.peer_card.onion_addr.clone(),
                    },
                ],
                active_invites: vec![],
                epoch: add.new_epoch,
            };
            inner.store.upsert_group(&group)?;

            req.status = RequestStatus::Accepted;
            inner.store.upsert_request(&req)?;
            // Mark ALL other pending requests (incoming or outgoing) for this same peer as Accepted.
            for mut other in inner.store.list_requests()? {
                if other.status == RequestStatus::Pending
                    && other.peer_card.pub_identity == req.peer_card.pub_identity
                {
                    other.status = RequestStatus::Accepted;
                    let _ = inner.store.upsert_request(&other);
                }
            }

            let acceptor_card = inner.build_card(&self.transport.my_address())?;
            let acc = HandshakeAccept {
                request_id: *request_id,
                dm_group_id,
                welcome_bytes: add.welcome_bytes,
                acceptor_card,
            };
            let packed = pack_payload(&acc)?;
            let sealed = seal_to_recipient(&req.peer_card.pub_identity.x25519_pub, &packed)?;

            (
                dm_group_id,
                req.peer_card.onion_addr,
                req.peer_card.pub_identity.ed25519_pub,
                sealed,
            )
        };

        let pkt = WirePacket::HandshakeAcc(sealed_acc);
        if self.transport.send_packet(&target_addr, &pkt).await.is_err() {
            let mb = DiscoveryCard::personal_mailbox_id(&target_ed);
            let env = pack_payload(&pkt)?;
            let relay = self.relay.lock().await.clone();
            let _ = relay.push_sealed_envelope(&mb, &env).await;
        }
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(dm_group_id)
    }

    pub async fn reject_handshake(&self, request_id: &[u8; 16], block: bool) -> Result<()> {
        let inner = self.inner.lock().await;
        let mut req = inner
            .store
            .get_request(request_id)?
            .ok_or_else(|| NetError::NotFound("request not found".into()))?;
        req.status = if block {
            RequestStatus::Blocked
        } else {
            RequestStatus::Ignored
        };
        inner.store.upsert_request(&req)?;
        drop(inner);
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    // ---- Groups & Custom Invites ----
    pub async fn create_group(
        &self,
        name: &str,
        icon_png: Option<Vec<u8>>,
        initial_contacts: &[[u8; 32]],
    ) -> Result<[u8; 32]> {
        let group_id = {
            let mut inner = self.inner.lock().await;
            let mut group_id = [0u8; 32];
            getrandom::fill(&mut group_id).map_err(|e| NetError::Transport(e.to_string()))?;
            inner.mls.create_group(group_id)?;
            inner.persist_mls()?;

            let my_id = inner.identity.public_identity();
            let rec = GroupRecord {
                metadata: GroupMetadata {
                    group_id,
                    name: name.trim().to_string(),
                    icon_png,
                    created_by: my_id.ed25519_pub,
                    is_dm: false,
                },
                members: vec![GroupMemberRecord {
                    pub_identity: my_id,
                    profile: inner.profile.discord_profile.clone(),
                    onion_addr: self.transport.my_address(),
                }],
                active_invites: vec![],
                epoch: 0,
            };
            inner.store.upsert_group(&rec)?;
            group_id
        };

        if !initial_contacts.is_empty() {
            let _ = self
                .invite_contacts_to_group(&group_id, initial_contacts)
                .await;
        }
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(group_id)
    }

    pub async fn update_group_metadata(
        &self,
        group_id: &[u8; 32],
        name: &str,
        icon_png: Option<Vec<u8>>,
    ) -> Result<()> {
        let meta = {
            let inner = self.inner.lock().await;
            let mut g = inner
                .store
                .get_group(group_id)?
                .ok_or_else(|| NetError::NotFound("group not found".into()))?;
            g.metadata.name = name.trim().to_string();
            if icon_png.is_some() {
                g.metadata.icon_png = icon_png;
            }
            inner.store.upsert_group(&g)?;
            g.metadata
        };
        let _ = self
            .send_chat_content(group_id, ChatContent::GroupMetaUpdate(meta))
            .await;
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    pub async fn create_invite_link(
        &self,
        group_id: &[u8; 32],
        expires_in_secs: Option<u64>,
        max_uses: Option<u32>,
    ) -> Result<String> {
        let inner = self.inner.lock().await;
        let mut g = inner
            .store
            .get_group(group_id)?
            .ok_or_else(|| NetError::NotFound("group not found".into()))?;
        let mut token = [0u8; 16];
        getrandom::fill(&mut token).map_err(|e| NetError::Transport(e.to_string()))?;
        let now_ms = current_timestamp_ms();
        let expires_at_ms = expires_in_secs.map(|s| now_ms + s * 1000);
        g.active_invites.push(InviteTokenRecord {
            token,
            created_at_ms: now_ms,
            expires_at_ms,
            max_uses,
            uses: 0,
        });
        inner.store.upsert_group(&g)?;

        let my_id = inner.identity.public_identity();
        let link = InviteLink {
            group_id: *group_id,
            group_name: g.metadata.name,
            inviter_onion: self.transport.my_address(),
            inviter_pubkey: my_id.ed25519_pub,
            inviter_x25519: my_id.x25519_pub,
            invite_token: token,
            expires_at_ms,
            max_uses,
        };
        Ok(encode_invite_uri(&link)?)
    }

    /// Sends interactive encrypted Group Invite Cards inside each contact's 1-on-1 SilenceCord DM.
    pub async fn invite_contacts_to_group(
        &self,
        group_id: &[u8; 32],
        contact_pubkeys: &[[u8; 32]],
    ) -> Result<usize> {
        let mut sent = 0usize;
        for pk in contact_pubkeys {
            let (dm_gid, proposal) = {
                let inner = self.inner.lock().await;
                let Some(contact) = inner.store.get_contact(pk)? else {
                    continue;
                };
                let mut g = inner
                    .store
                    .get_group(group_id)?
                    .ok_or_else(|| NetError::NotFound("group not found".into()))?;
                let mut token = [0u8; 16];
                getrandom::fill(&mut token).map_err(|e| NetError::Transport(e.to_string()))?;
                let expires_at_ms = Some(current_timestamp_ms() + 7 * 24 * 3600 * 1000);
                g.active_invites.push(InviteTokenRecord {
                    token,
                    created_at_ms: current_timestamp_ms(),
                    expires_at_ms,
                    max_uses: Some(1),
                    uses: 0,
                });
                inner.store.upsert_group(&g)?;

                let prop = GroupInviteProposal {
                    group_id: *group_id,
                    group_name: g.metadata.name,
                    icon_png: g.metadata.icon_png,
                    invite_token: token,
                    inviter_onion: self.transport.my_address(),
                    inviter_pubkey: inner.identity.public_identity().ed25519_pub,
                    expires_at_ms,
                    max_uses: Some(1),
                };
                (contact.dm_group_id, prop)
            };
            self.send_chat_content(&dm_gid, ChatContent::GroupInviteCard(proposal))
                .await?;
            sent += 1;
        }
        Ok(sent)
    }

    pub async fn join_group_by_invite_uri(&self, uri: &str) -> Result<()> {
        let link = decode_invite_uri(uri)?;
        self.send_group_join_request(
            link.group_id,
            link.invite_token,
            link.inviter_onion,
            link.inviter_pubkey,
            link.inviter_x25519,
        )
        .await
    }

    pub async fn accept_group_invite_card(&self, proposal: &GroupInviteProposal) -> Result<()> {
        let inviter_x25519 = {
            let inner = self.inner.lock().await;
            inner
                .store
                .get_contact(&proposal.inviter_pubkey)?
                .map(|c| c.pub_identity.x25519_pub)
                .ok_or_else(|| {
                    NetError::InvalidState(
                        "Cannot verify inviter key; add them as a contact first".into(),
                    )
                })?
        };
        self.send_group_join_request(
            proposal.group_id,
            proposal.invite_token,
            proposal.inviter_onion.clone(),
            proposal.inviter_pubkey,
            inviter_x25519,
        )
        .await
    }

    async fn send_group_join_request(
        &self,
        group_id: [u8; 32],
        invite_token: [u8; 16],
        inviter_onion: String,
        inviter_pubkey: [u8; 32],
        inviter_x25519: [u8; 32],
    ) -> Result<()> {
        let sealed = {
            let mut inner = self.inner.lock().await;
            let card = inner.build_card(&self.transport.my_address())?;
            inner.pending_group_joins.insert(group_id, inviter_pubkey);
            let req = GroupJoinRequest {
                group_id,
                invite_token,
                joiner_card: card,
            };
            let packed = pack_payload(&req)?;
            seal_to_recipient(&inviter_x25519, &packed)?
        };
        let pkt = WirePacket::GroupJoinReq(sealed);
        if self.transport.send_packet(&inviter_onion, &pkt).await.is_err() {
            let mb = DiscoveryCard::personal_mailbox_id(&inviter_pubkey);
            let env = pack_payload(&pkt)?;
            let relay = self.relay.lock().await.clone();
            let _ = relay.push_sealed_envelope(&mb, &env).await;
            let _ = self.events_tx.send(NodeEvent::Toast(
                "Inviter offline — join request queued in blind mailbox".into(),
            ));
        }
        Ok(())
    }

    // ---- Disappearing Messages ----
    pub async fn get_group_disappearing_ttl(&self, group_id: &[u8; 32]) -> Result<Option<u64>> {
        let inner = self.inner.lock().await;
        Ok(inner.store.get_group_disappearing_ttl(group_id)?)
    }

    pub async fn set_group_disappearing_ttl(
        &self,
        group_id: &[u8; 32],
        ttl_secs: Option<u64>,
    ) -> Result<()> {
        {
            let inner = self.inner.lock().await;
            inner.store.set_group_disappearing_ttl(group_id, ttl_secs)?;
        }
        self.send_chat_content(
            group_id,
            ChatContent::DisappearingTimerUpdate { ttl_secs },
        )
        .await?;
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    pub async fn mark_group_viewed(&self, group_id: &[u8; 32]) -> Result<usize> {
        let inner = self.inner.lock().await;
        Ok(inner
            .store
            .mark_group_messages_viewed(group_id, current_timestamp_ms())?)
    }

    pub async fn list_group_expirations(
        &self,
        group_id: &[u8; 32],
    ) -> Result<HashMap<[u8; 32], (u64, Option<u64>)>> {
        let inner = self.inner.lock().await;
        Ok(inner.store.list_group_expirations(group_id)?)
    }

    pub async fn purge_expired_messages(&self) -> Result<silence_storage::PurgedExpired> {
        let purged = {
            let inner = self.inner.lock().await;
            inner.store.purge_expired_messages(current_timestamp_ms())?
        };
        if !purged.media_ids.is_empty() {
            self.pending_purged_media
                .write()
                .await
                .extend_from_slice(&purged.media_ids);
        }
        if !purged.msg_ids.is_empty() {
            let _ = self.events_tx.send(NodeEvent::StateChanged);
        }
        Ok(purged)
    }

    pub async fn drain_purged_media_ids(&self) -> Vec<[u8; 32]> {
        std::mem::take(&mut *self.pending_purged_media.write().await)
    }

    // ---- Messaging ----
    pub async fn send_text_message(
        &self,
        group_id: &[u8; 32],
        body: &str,
        reply_to: Option<[u8; 32]>,
        fetch_embeds: bool,
    ) -> Result<StoredMessage> {
        let mut embeds = Vec::new();
        if fetch_embeds {
            for u in extract_urls(body) {
                if let Ok(Some(em)) = fetch_private_embed(&u, &self.http).await {
                    embeds.push(em);
                }
            }
        }
        let inner_content = ChatContent::Text {
            body: body.to_string(),
            reply_to,
            embeds,
            attachments: vec![],
        };
        let content = match self.get_group_disappearing_ttl(group_id).await? {
            Some(ttl_secs) => ChatContent::Expiring {
                ttl_secs,
                inner: Box::new(inner_content),
            },
            None => inner_content,
        };
        self.send_chat_content(group_id, content).await
    }

    pub async fn send_reaction(
        &self,
        group_id: &[u8; 32],
        target_msg_id: [u8; 32],
        emoji: &str,
        add: bool,
    ) -> Result<StoredMessage> {
        self.send_chat_content(
            group_id,
            ChatContent::Reaction {
                target_msg_id,
                emoji: emoji.to_string(),
                add,
            },
        )
        .await
    }

    pub async fn send_file_attachment(
        &self,
        group_id: &[u8; 32],
        path: &Path,
        caption: &str,
    ) -> Result<StoredMessage> {
        let raw_bytes = tokio::fs::read(path).await?;
        let filename = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file.bin".into());
        let detected_mime = guess_mime(&filename, &raw_bytes);

        let mut width = None;
        let mut height = None;
        let mut duration_ms = None;
        let mut thumbnail_bytes = None;

        // Strip EXIF/GPS metadata automatically for images/GIFs before encryption!
        let (clean_bytes, final_mime) = if detected_mime.starts_with("image/") {
            match strip_exif_and_prepare(&raw_bytes, &detected_mime) {
                Ok(prep) => {
                    width = Some(prep.width);
                    height = Some(prep.height);
                    thumbnail_bytes = if prep.thumbnail_png.is_empty() {
                        None
                    } else {
                        Some(prep.thumbnail_png)
                    };
                    (prep.clean_bytes, prep.mime)
                }
                Err(_) => (raw_bytes, detected_mime),
            }
        } else {
            (raw_bytes, detected_mime)
        };

        let mut file_key = [0u8; 32];
        getrandom::fill(&mut file_key).map_err(|e| NetError::Transport(e.to_string()))?;
        let (ciphertext, summary) = encrypt_bytes(&clean_bytes, &file_key, DEFAULT_CHUNK_SIZE)?;

        // For videos, extract thumbnail strictly in memory from the encrypted SCMF stream
        if final_mime.starts_with("video/") {
            if let Ok((thumb, w, h, dur)) =
                InMemoryVideoPlayer::extract_thumbnail_png(&ciphertext, &file_key)
            {
                width = Some(w);
                height = Some(h);
                duration_ms = Some(dur);
                thumbnail_bytes = Some(thumb);
            }
        }

        let inline_ciphertext = if ciphertext.len() <= INLINE_MEDIA_LIMIT {
            Some(ciphertext.clone())
        } else {
            None
        };

        let ptr = MediaPointer {
            media_id: summary.blake3_hash,
            filename,
            mime: final_mime,
            plaintext_size: summary.plaintext_len,
            ciphertext_size: summary.ciphertext_len,
            file_key,
            chunk_size: summary.chunk_size,
            width,
            height,
            duration_ms,
            thumbnail_bytes,
            inline_ciphertext,
            seeder_onions: vec![self.transport.my_address()],
        };

        {
            let inner = self.inner.lock().await;
            inner.store.save_media_blob(&ptr, &ciphertext)?;
        }

        let inner_content = ChatContent::Text {
            body: caption.to_string(),
            reply_to: None,
            embeds: vec![],
            attachments: vec![ptr],
        };
        let content = match self.get_group_disappearing_ttl(group_id).await? {
            Some(ttl_secs) => ChatContent::Expiring {
                ttl_secs,
                inner: Box::new(inner_content),
            },
            None => inner_content,
        };
        self.send_chat_content(group_id, content).await
    }

    pub async fn active_media_downloads(&self) -> HashMap<[u8; 32], (u64, u64)> {
        use std::sync::atomic::Ordering;
        self.media_progress
            .read()
            .await
            .iter()
            .map(|(id, (done, total))| (*id, (done.load(Ordering::Relaxed), *total)))
            .collect()
    }

    pub async fn download_media(&self, ptr: &MediaPointer) -> Result<Vec<u8>> {
        use std::sync::atomic::{AtomicU64, Ordering};
        if let Some(local) = self.load_media_blob(&ptr.media_id).await? {
            return Ok(local);
        }
        if let Some(inline) = &ptr.inline_ciphertext {
            let inner = self.inner.lock().await;
            inner.store.save_media_blob(ptr, inline)?;
            return Ok(inline.clone());
        }

        let (final_path, part_path) = {
            let inner = self.inner.lock().await;
            let fp = inner.store.media_blob_path(&ptr.media_id);
            let pp = inner
                .store
                .blobs_dir()
                .join(format!("{}.scmf.part", hex::encode(ptr.media_id)));
            (fp, pp)
        };

        let initial_offset = std::fs::metadata(&part_path)
            .map(|m| m.len())
            .unwrap_or(0);
        let initial_offset = if initial_offset > ptr.ciphertext_size {
            let _ = std::fs::remove_file(&part_path);
            0
        } else {
            initial_offset
        };

        let progress = Arc::new(AtomicU64::new(initial_offset));
        self.media_progress
            .write()
            .await
            .insert(ptr.media_id, (Arc::clone(&progress), ptr.ciphertext_size));

        let my_addr = self.transport.my_address();
        let mut seeders = ptr.seeder_onions.clone();
        seeders.retain(|s| s != &my_addr);

        let mut downloaded_ok = initial_offset == ptr.ciphertext_size && ptr.ciphertext_size > 0;
        let mut streaming_unsupported = false;

        if !downloaded_ok {
            'seeder_loop: for seeder in &seeders {
                for attempt in 0..3 {
                    let current_offset = std::fs::metadata(&part_path)
                        .map(|m| m.len())
                        .unwrap_or(0);
                    if current_offset == ptr.ciphertext_size && ptr.ciphertext_size > 0 {
                        downloaded_ok = true;
                        break 'seeder_loop;
                    }
                    match self
                        .transport
                        .stream_media_to_file(
                            seeder,
                            ptr.media_id,
                            current_offset,
                            &part_path,
                            Arc::clone(&progress),
                        )
                        .await
                    {
                        Ok(total) if total == ptr.ciphertext_size => {
                            progress.store(total, Ordering::Relaxed);
                            downloaded_ok = true;
                            break 'seeder_loop;
                        }
                        Ok(_) => {
                            let _ = std::fs::remove_file(&part_path);
                        }
                        Err(NetError::Transport(ref msg)) if msg == "streaming unsupported" => {
                            streaming_unsupported = true;
                            break 'seeder_loop;
                        }
                        Err(_) => {
                            if attempt < 2 {
                                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            }
                        }
                    }
                }
            }
        }

        if downloaded_ok {
            let verify_ok = std::fs::File::open(&part_path)
                .ok()
                .and_then(|f| DecryptingReader::new(f, &ptr.file_key).ok())
                .is_some();
            if verify_ok {
                let _ = std::fs::rename(&part_path, &final_path);
                {
                    let inner = self.inner.lock().await;
                    let _ = inner.store.register_existing_media_blob(ptr, &final_path);
                }
                self.media_progress.write().await.remove(&ptr.media_id);
                return Ok(std::fs::read(&final_path)?);
            } else {
                let _ = std::fs::remove_file(&part_path);
            }
        }

        // Legacy fallback only when transport explicitly reports streaming is unsupported.
        if streaming_unsupported {
            let num_chunks = if ptr.plaintext_size == 0 {
                1
            } else {
                ptr.plaintext_size.div_ceil(ptr.chunk_size as u64) as u32
            };
            for seeder in seeders {
                let mut full = Vec::with_capacity(ptr.ciphertext_size as usize);
                let mut ok = true;
                for chunk_index in 0..num_chunks {
                    let req = WirePacket::MediaChunkReq {
                        media_id: ptr.media_id,
                        chunk_index,
                        chunk_size: ptr.chunk_size,
                    };
                    match self.transport.request_packet(&seeder, &req).await {
                        Ok(Some(WirePacket::MediaChunkResp {
                            data: Some(bytes), ..
                        })) => {
                            full.extend_from_slice(&bytes);
                            progress.store(full.len() as u64, Ordering::Relaxed);
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && full.len() as u64 == ptr.ciphertext_size {
                    let verify = DecryptingReader::new(std::io::Cursor::new(&full), &ptr.file_key);
                    if verify.is_ok() {
                        let inner = self.inner.lock().await;
                        inner.store.save_media_blob(ptr, &full)?;
                        drop(inner);
                        self.media_progress.write().await.remove(&ptr.media_id);
                        return Ok(full);
                    }
                }
            }
        }

        self.media_progress.write().await.remove(&ptr.media_id);
        Err(NetError::NotFound(
            "No online peer currently seeding this encrypted file".into(),
        ))
    }

    async fn send_chat_content(
        &self,
        group_id: &[u8; 32],
        content: ChatContent,
    ) -> Result<StoredMessage> {
        let (stored, pkt, targets, mailbox_id) = {
            let mut inner = self.inner.lock().await;
            let now_ms = current_timestamp_ms();
            let (hlc_ms, hlc_counter) = inner.hlc.tick_local(now_ms);
            let parents = inner.store.latest_msg_ids(group_id, 4)?;
            let my_pk = inner.identity.public_identity().ed25519_pub;
            let msg = DagMessage::new(*group_id, my_pk, hlc_ms, hlc_counter, parents, content)?;
            let payload_plain = pack_payload(&msg)?;
            let mls_ct = inner
                .mls
                .encrypt_application_message(group_id, &payload_plain)?;
            let epoch = inner.mls.group_epoch(group_id)?;
            let mb_id = inner.mls.derive_mailbox_id(group_id)?;
            inner.persist_mls()?;

            let env_hash = *blake3::hash(&mls_ct).as_bytes();
            inner
                .store
                .store_mls_envelope(group_id, &env_hash, &mls_ct, now_ms)?;

            // Sender immediately counts as having viewed their own expiring message.
            if let Some(ttl_secs) = msg.content.expiring_ttl_secs() {
                inner.store.record_message_expiration(
                    &msg.msg_id,
                    group_id,
                    ttl_secs,
                    Some(now_ms + ttl_secs * 1000),
                    Some(&env_hash),
                )?;
            }

            let mut stored = StoredMessage {
                msg,
                delivery: DeliveryState::Sending,
            };
            inner.store.upsert_message(&stored)?;

            let group = inner
                .store
                .get_group(group_id)?
                .ok_or_else(|| NetError::NotFound("group not found".into()))?;
            let my_addr = self.transport.my_address();
            let targets: Vec<String> = group
                .members
                .into_iter()
                .filter(|m| m.pub_identity.ed25519_pub != my_pk && m.onion_addr != my_addr)
                .map(|m| m.onion_addr)
                .collect();

            let pkt = WirePacket::MlsCiphertext {
                group_id: *group_id,
                epoch,
                payload: mls_ct,
            };
            stored.delivery = if targets.is_empty() {
                DeliveryState::SentDirect
            } else {
                DeliveryState::Sending
            };
            (stored, pkt, targets, mb_id)
        };

        let mut any_direct = false;
        let mut any_failed = false;
        for addr in &targets {
            if self.transport.send_packet(addr, &pkt).await.is_ok() {
                any_direct = true;
            } else {
                any_failed = true;
            }
        }

        let mut final_stored = stored;
        if any_failed {
            // Queue encrypted MLS ciphertext onto the epoch-derived blind relay mailbox over Tor!
            if let Ok(env) = pack_payload(&pkt) {
                let relay = self.relay.lock().await.clone();
                let _ = relay.push_sealed_envelope(&mailbox_id, &env).await;
            }
            final_stored.delivery = if any_direct {
                DeliveryState::SentDirect
            } else {
                DeliveryState::QueuedBlindRelay
            };
        } else {
            final_stored.delivery = DeliveryState::SentDirect;
        }

        {
            let inner = self.inner.lock().await;
            inner.store.upsert_message(&final_stored)?;
        }
        let _ = self
            .events_tx
            .send(NodeEvent::NewMessage { group_id: *group_id });
        Ok(final_stored)
    }

    // ---- Incoming Packet Handling ----
    async fn handle_incoming_packet(&self, pkt: WirePacket) -> Option<WirePacket> {
        match pkt {
            WirePacket::Ping => Some(WirePacket::Pong),
            WirePacket::HandshakeReq(sealed) => {
                let _ = self.process_handshake_req(&sealed).await;
                None
            }
            WirePacket::HandshakeAcc(sealed) => {
                let _ = self.process_handshake_acc(&sealed).await;
                None
            }
            WirePacket::GroupJoinReq(sealed) => {
                let _ = self.process_group_join_req(&sealed).await;
                None
            }
            WirePacket::GroupJoinWelc(sealed) => {
                let _ = self.process_group_join_welcome(&sealed).await;
                None
            }
            WirePacket::MlsCiphertext {
                group_id, payload, ..
            } => {
                let _ = self.process_mls_packet(group_id, &payload).await;
                None
            }
            WirePacket::DagSyncReq {
                group_id,
                known_msg_ids: _,
            } => {
                let inner = self.inner.lock().await;
                let envs = inner.store.list_mls_envelopes(&group_id, 200).unwrap_or_default();
                Some(WirePacket::DagSyncResp {
                    group_id,
                    mls_envelopes: envs,
                })
            }
            WirePacket::DagSyncResp {
                group_id,
                mls_envelopes,
            } => {
                for env in mls_envelopes {
                    let _ = self.process_mls_packet(group_id, &env).await;
                }
                None
            }
            WirePacket::MediaChunkReq {
                media_id,
                chunk_index,
                chunk_size,
            } => {
                let data = self
                    .read_encrypted_chunk(&media_id, chunk_index, chunk_size)
                    .await;
                Some(WirePacket::MediaChunkResp {
                    media_id,
                    chunk_index,
                    data,
                })
            }
            WirePacket::MediaChunkResp { .. }
            | WirePacket::MediaStreamReq { .. }
            | WirePacket::Pong
            | WirePacket::PresencePong { .. } => None,
            WirePacket::PresencePing {
                sender_pubkey,
                timestamp_ms,
                signature,
            } => {
                let now = current_timestamp_ms();
                if now.abs_diff(timestamp_ms) > PRESENCE_MAX_SKEW_MS {
                    return None;
                }
                if verify_presence(&sender_pubkey, "ping", None, timestamp_ms, &signature).is_err()
                {
                    return None;
                }
                let reply_opt = {
                    let inner = self.inner.lock().await;
                    if inner.profile.appear_offline {
                        return None;
                    }
                    let is_contact = inner
                        .store
                        .get_contact(&sender_pubkey.ed25519_pub)
                        .ok()
                        .flatten()
                        .is_some();
                    if !is_contact {
                        return None;
                    }
                    let status = PresenceStatus::Online;
                    let sig = sign_presence(&inner.identity, "pong", Some(status), now);
                    Some(WirePacket::PresencePong {
                        responder_pubkey: inner.identity.public_identity(),
                        status,
                        timestamp_ms: now,
                        signature: sig,
                    })
                };
                if reply_opt.is_some() {
                    self.peer_presence.write().await.insert(
                        sender_pubkey.ed25519_pub,
                        PeerPresenceInfo {
                            status: PresenceStatus::Online,
                            last_seen_ms: now,
                        },
                    );
                }
                reply_opt
            }
        }
    }

    async fn read_encrypted_chunk(
        &self,
        media_id: &[u8; 32],
        chunk_index: u32,
        chunk_size: u32,
    ) -> Option<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let path = self.inner.lock().await.store.media_blob_path(media_id);
        let mut file = std::fs::File::open(path).ok()?;
        let file_len = file.metadata().ok()?.len();
        let stride = chunk_size as u64 + 16; // XChaCha20-Poly1305 tag
        let header_len = 33u64;
        let (start, end) = if chunk_index == 0 {
            (0u64, (header_len + stride).min(file_len))
        } else {
            let s = header_len + (chunk_index as u64) * stride;
            if s >= file_len {
                return None;
            }
            (s, (s + stride).min(file_len))
        };
        file.seek(SeekFrom::Start(start)).ok()?;
        let mut buf = vec![0u8; (end - start) as usize];
        file.read_exact(&mut buf).ok()?;
        Some(buf)
    }

    async fn process_handshake_req(&self, sealed: &[u8]) -> Result<()> {
        let inner = self.inner.lock().await;
        let plain = open_sealed(inner.identity.x25519_secret(), sealed)?;
        let req: HandshakeRequest = unpack_payload(&plain)?;
        req.sender_card.verify()?;

        // Already connected contact: update address/profile if changed and skip creating any request.
        if let Some(mut contact) = inner
            .store
            .get_contact(&req.sender_card.pub_identity.ed25519_pub)?
        {
            let mut changed = false;
            if contact.onion_addr != req.sender_card.onion_addr {
                contact.onion_addr = req.sender_card.onion_addr;
                changed = true;
            }
            if req.sender_card.profile.is_some() && contact.profile != req.sender_card.profile {
                contact.profile = req.sender_card.profile;
                changed = true;
            }
            if changed {
                let _ = inner.store.upsert_contact(&contact);
            }
            return Ok(());
        }

        // Check if peer is blocked or already has a pending incoming request.
        let existing = inner.store.list_requests()?;
        if existing.iter().any(|r| {
            r.peer_card.pub_identity == req.sender_card.pub_identity
                && r.status == RequestStatus::Blocked
        }) {
            return Ok(());
        }

        if let Some(mut prev) = existing.into_iter().find(|r| {
            r.peer_card.pub_identity == req.sender_card.pub_identity
                && r.direction == RequestDirection::Incoming
                && r.status == RequestStatus::Pending
        }) {
            prev.peer_card = req.sender_card;
            prev.intro_message = req.intro_message;
            prev.created_at_ms = current_timestamp_ms();
            inner.store.upsert_request(&prev)?;
        } else {
            let rec = HandshakeRequestRecord {
                request_id: req.request_id,
                direction: RequestDirection::Incoming,
                status: RequestStatus::Pending,
                peer_card: req.sender_card,
                intro_message: req.intro_message,
                created_at_ms: current_timestamp_ms(),
            };
            inner.store.upsert_request(&rec)?;
        }
        drop(inner);
        let _ = self.events_tx.send(NodeEvent::NewRequest);
        Ok(())
    }

    async fn process_handshake_acc(&self, sealed: &[u8]) -> Result<()> {
        let mut inner = self.inner.lock().await;
        let plain = open_sealed(inner.identity.x25519_secret(), sealed)?;
        let acc: HandshakeAccept = unpack_payload(&plain)?;
        acc.acceptor_card.verify()?;

        let joined = inner.mls.join_from_welcome(&acc.welcome_bytes)?;
        inner.persist_mls()?;

        let my_id = inner.identity.public_identity();
        let contact = ContactRecord {
            pub_identity: acc.acceptor_card.pub_identity.clone(),
            profile: acc.acceptor_card.profile.clone(),
            onion_addr: acc.acceptor_card.onion_addr.clone(),
            dm_group_id: joined.group_id,
            tofu_verified: true,
            key_warning: None,
            last_seen_ms: current_timestamp_ms(),
        };
        inner.store.upsert_contact(&contact)?;

        let group = GroupRecord {
            metadata: GroupMetadata {
                group_id: joined.group_id,
                name: contact.display_name(),
                icon_png: None,
                created_by: acc.acceptor_card.pub_identity.ed25519_pub,
                is_dm: true,
            },
            members: vec![
                GroupMemberRecord {
                    pub_identity: my_id,
                    profile: inner.profile.discord_profile.clone(),
                    onion_addr: self.transport.my_address(),
                },
                GroupMemberRecord {
                    pub_identity: acc.acceptor_card.pub_identity,
                    profile: acc.acceptor_card.profile,
                    onion_addr: acc.acceptor_card.onion_addr,
                },
            ],
            active_invites: vec![],
            epoch: joined.epoch,
        };
        inner.store.upsert_group(&group)?;

        if let Some(mut req) = inner.store.get_request(&acc.request_id)? {
            req.status = RequestStatus::Accepted;
            inner.store.upsert_request(&req)?;
        }
        // Mark ALL pending requests for this peer as Accepted to prevent orphaned duplicates.
        for mut other in inner.store.list_requests()? {
            if other.status == RequestStatus::Pending
                && other.peer_card.pub_identity == contact.pub_identity
            {
                other.status = RequestStatus::Accepted;
                let _ = inner.store.upsert_request(&other);
            }
        }
        drop(inner);
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    async fn process_group_join_req(&self, sealed: &[u8]) -> Result<()> {
        let (group_id, existing_peer_addrs, commit_pkt, welcome_addr, welcome_pkt, joiner_ed, joiner_announcement) = {
            let mut inner = self.inner.lock().await;
            let plain = open_sealed(inner.identity.x25519_secret(), sealed)?;
            let req: GroupJoinRequest = unpack_payload(&plain)?;
            req.joiner_card.verify()?;

            let mut group = inner
                .store
                .get_group(&req.group_id)?
                .ok_or_else(|| NetError::NotFound("group not found".into()))?;
            let now_ms = current_timestamp_ms();
            let inv_pos = group
                .active_invites
                .iter()
                .position(|inv| {
                    inv.token == req.invite_token
                        && inv.expires_at_ms.map(|e| now_ms <= e).unwrap_or(true)
                        && inv.max_uses.map(|m| inv.uses < m).unwrap_or(true)
                })
                .ok_or_else(|| NetError::InvalidState("invite token invalid or expired".into()))?;
            group.active_invites[inv_pos].uses += 1;

            let my_addr = self.transport.my_address();
            let existing_peer_addrs: Vec<String> = group
                .members
                .iter()
                .filter(|m| {
                    m.pub_identity.ed25519_pub != inner.identity.public_identity().ed25519_pub
                        && m.onion_addr != my_addr
                })
                .map(|m| m.onion_addr.clone())
                .collect();

            let add = inner
                .mls
                .add_members(&req.group_id, &[req.joiner_card.key_package.clone()])?;
            inner.persist_mls()?;

            if !group
                .members
                .iter()
                .any(|m| m.pub_identity == req.joiner_card.pub_identity)
            {
                group.members.push(GroupMemberRecord {
                    pub_identity: req.joiner_card.pub_identity.clone(),
                    profile: req.joiner_card.profile.clone(),
                    onion_addr: req.joiner_card.onion_addr.clone(),
                });
            }
            group.epoch = add.new_epoch;
            inner.store.upsert_group(&group)?;

            let peer_onions = group
                .members
                .iter()
                .map(|m| (m.pub_identity.clone(), m.onion_addr.clone(), m.profile.clone()))
                .collect();
            let welc = GroupJoinWelcome {
                group_id: req.group_id,
                metadata: group.metadata.clone(),
                welcome_bytes: add.welcome_bytes,
                peer_onions,
            };
            let sealed_welc =
                seal_to_recipient(&req.joiner_card.pub_identity.x25519_pub, &pack_payload(&welc)?)?;

            let commit_pkt = WirePacket::MlsCiphertext {
                group_id: req.group_id,
                epoch: add.new_epoch,
                payload: add.commit_bytes,
            };
            let welcome_pkt = WirePacket::GroupJoinWelc(sealed_welc);

            let joiner_pub = req.joiner_card.pub_identity.clone();
            let joiner_profile = req.joiner_card.profile.clone();
            let joiner_addr = req.joiner_card.onion_addr.clone();
            (
                req.group_id,
                existing_peer_addrs,
                commit_pkt,
                req.joiner_card.onion_addr,
                welcome_pkt,
                req.joiner_card.pub_identity.ed25519_pub,
                ChatContent::PeerAnnouncement {
                    pub_identity: joiner_pub,
                    onion_addr: joiner_addr,
                    profile: joiner_profile,
                },
            )
        };

        // Deliver MLS Commit to existing members so everyone stays in sync at epoch E+1!
        for addr in existing_peer_addrs {
            let _ = self.transport.send_packet(&addr, &commit_pkt).await;
        }
        // Deliver Welcome to the new joiner (with blind mailbox fallback).
        if self
            .transport
            .send_packet(&welcome_addr, &welcome_pkt)
            .await
            .is_err()
        {
            let mb = DiscoveryCard::personal_mailbox_id(&joiner_ed);
            if let Ok(env) = pack_payload(&welcome_pkt) {
                let relay = self.relay.lock().await.clone();
                let _ = relay.push_sealed_envelope(&mb, &env).await;
            }
        }
        // Announce the new joiner's address inside the MLS group so existing peers learn it.
        let _ = self.send_chat_content(&group_id, joiner_announcement).await;
        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    async fn process_group_join_welcome(&self, sealed: &[u8]) -> Result<()> {
        let (group_id, sync_peers) = {
            let mut inner = self.inner.lock().await;
            let plain = open_sealed(inner.identity.x25519_secret(), sealed)?;
            let welc: GroupJoinWelcome = unpack_payload(&plain)?;
            let joined = inner.mls.join_from_welcome(&welc.welcome_bytes)?;
            inner.persist_mls()?;

            let members: Vec<GroupMemberRecord> = welc
                .peer_onions
                .into_iter()
                .map(|(pub_identity, onion_addr, profile)| GroupMemberRecord {
                    pub_identity,
                    profile,
                    onion_addr,
                })
                .collect();
            let my_addr = self.transport.my_address();
            let sync_peers: Vec<String> = members
                .iter()
                .filter(|m| m.onion_addr != my_addr)
                .map(|m| m.onion_addr.clone())
                .collect();

            let rec = GroupRecord {
                metadata: welc.metadata,
                members,
                active_invites: vec![],
                epoch: joined.epoch,
            };
            inner.store.upsert_group(&rec)?;
            inner.pending_group_joins.remove(&joined.group_id);
            (joined.group_id, sync_peers)
        };

        // Request missed history via peer-assisted Causal DAG sync
        let sync_req = WirePacket::DagSyncReq {
            group_id,
            known_msg_ids: vec![],
        };
        for addr in sync_peers.iter().take(2) {
            if let Ok(Some(resp)) = self.transport.request_packet(addr, &sync_req).await {
                let _ = Box::pin(self.handle_incoming_packet(resp)).await;
                break;
            }
        }

        let _ = self.events_tx.send(NodeEvent::StateChanged);
        Ok(())
    }

    async fn process_mls_packet(&self, group_id: [u8; 32], mls_bytes: &[u8]) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if !inner.mls.has_group(&group_id) {
            return Ok(());
        }
        let outcome = inner.mls.process_message(&group_id, mls_bytes)?;
        inner.persist_mls()?;

        match outcome {
            ProcessedMlsMessage::Application(plain) => {
                let msg: DagMessage = unpack_payload(&plain)?;
                let now_ms = current_timestamp_ms();
                inner.hlc.observe_remote(now_ms, msg.hlc_ms, msg.hlc_counter);
                let env_hash = *blake3::hash(mls_bytes).as_bytes();
                inner
                    .store
                    .store_mls_envelope(&group_id, &env_hash, mls_bytes, now_ms)?;

                // Apply group metadata update automatically
                if let ChatContent::GroupMetaUpdate(meta) = &msg.content {
                    if let Some(mut g) = inner.store.get_group(&group_id)? {
                        g.metadata.name = meta.name.clone();
                        g.metadata.icon_png = meta.icon_png.clone();
                        inner.store.upsert_group(&g)?;
                    }
                }
                // Apply inline peer announcement
                if let ChatContent::PeerAnnouncement {
                    pub_identity,
                    onion_addr,
                    profile,
                } = &msg.content
                {
                    if let Some(mut g) = inner.store.get_group(&group_id)? {
                        if let Some(m) = g
                            .members
                            .iter_mut()
                            .find(|m| m.pub_identity == *pub_identity)
                        {
                            m.onion_addr = onion_addr.clone();
                            if profile.is_some() {
                                m.profile = profile.clone();
                            }
                        } else {
                            g.members.push(GroupMemberRecord {
                                pub_identity: pub_identity.clone(),
                                profile: profile.clone(),
                                onion_addr: onion_addr.clone(),
                            });
                        }
                        inner.store.upsert_group(&g)?;
                    }
                }

                // Apply disappearing message timer update
                if let ChatContent::DisappearingTimerUpdate { ttl_secs } = &msg.content {
                    inner.store.set_group_disappearing_ttl(&group_id, *ttl_secs)?;
                }
                // Arm disappearing countdown until recipient actually views the chat!
                if let Some(ttl_secs) = msg.content.expiring_ttl_secs() {
                    inner.store.record_message_expiration(
                        &msg.msg_id,
                        &group_id,
                        ttl_secs,
                        None,
                        Some(&env_hash),
                    )?;
                }

                inner.store.upsert_message(&StoredMessage {
                    msg,
                    delivery: DeliveryState::Received,
                })?;
                drop(inner);
                let _ = self.events_tx.send(NodeEvent::NewMessage { group_id });
            }
            ProcessedMlsMessage::CommitApplied { new_epoch } => {
                if let Some(mut g) = inner.store.get_group(&group_id)? {
                    g.epoch = new_epoch;
                    inner.store.upsert_group(&g)?;
                }
                drop(inner);
                let _ = self.events_tx.send(NodeEvent::StateChanged);
            }
            ProcessedMlsMessage::RemovedFromGroup => {
                drop(inner);
                let _ = self.events_tx.send(NodeEvent::Toast(
                    "You were removed from an encrypted group".into(),
                ));
                let _ = self.events_tx.send(NodeEvent::StateChanged);
            }
            ProcessedMlsMessage::ProposalStored | ProcessedMlsMessage::IgnoredOwn => {}
        }
        Ok(())
    }

    async fn poll_blind_mailboxes(&self) -> Result<()> {
        let (personal_mb, group_mbs, since_s) = {
            let inner = self.inner.lock().await;
            let personal_mb =
                DiscoveryCard::personal_mailbox_id(&inner.identity.public_identity().ed25519_pub);
            let mut group_mbs = Vec::new();
            for gid in inner.store.list_all_group_ids().unwrap_or_default() {
                if let Ok(mb) = inner.mls.derive_mailbox_id(&gid) {
                    group_mbs.push(mb);
                }
            }
            (personal_mb, group_mbs, inner.profile.last_relay_sync_ts)
        };

        let relay = self.relay.lock().await.clone();
        let mut envelopes = relay.fetch_mailbox(&personal_mb, since_s).await;
        for gmb in group_mbs {
            envelopes.extend(relay.fetch_mailbox(&gmb, since_s).await);
        }

        for (ev_id, bytes) in envelopes {
            let is_new = self
                .inner
                .lock()
                .await
                .store
                .mark_relay_event_seen(&ev_id)
                .unwrap_or(false);
            if !is_new {
                continue;
            }
            if let Ok(pkt) = unpack_payload::<WirePacket>(&bytes) {
                let _ = self.handle_incoming_packet(pkt).await;
            }
        }

        let mut inner = self.inner.lock().await;
        inner.profile.last_relay_sync_ts = (current_timestamp_ms() / 1000).saturating_sub(30);
        let _ = inner.store.save_profile(&inner.profile);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_transport::LocalTcpTransport;
    use silence_crypto::DecryptingReader;
    use std::io::Cursor;

    async fn spawn_peer(name: &str) -> (Arc<SilenceNode>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "silencecord-e2e-{name}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let keys = IdentityKeys::generate().unwrap();
        let store = EncryptedStore::open(&dir, *keys.storage_master_key()).unwrap();
        let transport: Arc<dyn Transport> = Arc::new(LocalTcpTransport::bind(0).await.unwrap());
        let relay = BlindRelayClient::new(vec![], None);
        let profile = DiscordProfile {
            discord_id: format!("id_{name}"),
            username: name.into(),
            global_name: Some(name.to_uppercase()),
            avatar_hash: None,
        };
        let node = SilenceNode::start(keys, store, transport, relay, Some(profile))
            .await
            .unwrap();
        (node, dir)
    }

    async fn wait_for<F, Fut>(label: &str, mut cond: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if cond().await {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {label}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    #[tokio::test]
    async fn end_to_end_three_peer_handshake_group_invites_and_encrypted_media() {
        let (alice, dir_a) = spawn_peer("alice").await;
        let (bob, dir_b) = spawn_peer("bob").await;
        let (charlie, dir_c) = spawn_peer("charlie").await;

        // 1. Alice <-> Bob handshake via Contact Link
        let bob_uri = bob.my_contact_uri().await.unwrap();
        alice.start_handshake_by_uri(&bob_uri, "Hey Bob!").await.unwrap();
        wait_for("bob receives handshake request", || async {
            !bob.list_requests().await.unwrap().is_empty()
        })
        .await;
        let bob_reqs = bob.list_requests().await.unwrap();
        assert_eq!(bob_reqs.len(), 1);
        let dm_gid = bob.accept_handshake(&bob_reqs[0].request_id).await.unwrap();
        wait_for("alice receives accepted DM group", || async {
            alice.get_group(&dm_gid).await.unwrap().is_some()
        })
        .await;

        // 2. 1-on-1 encrypted DM
        alice
            .send_text_message(&dm_gid, "private 1-to-1 over MLS!", None, false)
            .await
            .unwrap();
        wait_for("bob receives 1-on-1 DM", || async {
            !bob.list_ordered_messages(&dm_gid).await.unwrap().is_empty()
        })
        .await;
        let bob_dm_msgs = bob.list_ordered_messages(&dm_gid).await.unwrap();
        assert_eq!(bob_dm_msgs.len(), 1);
        match &bob_dm_msgs[0].msg.content {
            ChatContent::Text { body, .. } => assert_eq!(body, "private 1-to-1 over MLS!"),
            _ => panic!("expected text"),
        }

        // 3. Alice creates solo group (no members yet), updates name
        let gid = alice.create_group("Temp Name", None, &[]).await.unwrap();
        alice
            .update_group_metadata(&gid, "Weekend Squad", None)
            .await
            .unwrap();
        assert_eq!(
            alice.get_group(&gid).await.unwrap().unwrap().metadata.name,
            "Weekend Squad"
        );

        // 4. Alice invites Bob via interactive GroupInviteCard inside DM
        alice
            .invite_contacts_to_group(&gid, &[bob.public_identity().await.ed25519_pub])
            .await
            .unwrap();
        wait_for("bob receives group invite card", || async {
            bob.list_ordered_messages(&dm_gid)
                .await
                .unwrap()
                .iter()
                .any(|m| matches!(&m.msg.content, ChatContent::GroupInviteCard(_)))
        })
        .await;
        let bob_dm_msgs = bob.list_ordered_messages(&dm_gid).await.unwrap();
        let invite_card = bob_dm_msgs
            .iter()
            .find_map(|m| match &m.msg.content {
                ChatContent::GroupInviteCard(p) => Some(p.clone()),
                _ => None,
            })
            .expect("bob should receive group invite card in DM");
        bob.accept_group_invite_card(&invite_card).await.unwrap();
        wait_for("bob joins MLS group", || async {
            bob.get_group(&gid).await.unwrap().is_some()
        })
        .await;
        wait_for("alice sees bob in MLS group", || async {
            alice
                .get_group(&gid)
                .await
                .unwrap()
                .map(|g| g.members.len() >= 2)
                .unwrap_or(false)
        })
        .await;

        // 5. Alice creates shareable silence://invite/... link for Charlie
        let invite_uri = alice
            .create_invite_link(&gid, Some(3600), Some(2))
            .await
            .unwrap();
        charlie.join_group_by_invite_uri(&invite_uri).await.unwrap();
        wait_for("charlie joins MLS group with 3 members", || async {
            charlie
                .get_group(&gid)
                .await
                .unwrap()
                .map(|g| g.members.len() >= 3)
                .unwrap_or(false)
        })
        .await;
        wait_for("alice sees 3 members in MLS group", || async {
            alice
                .get_group(&gid)
                .await
                .unwrap()
                .map(|g| g.members.len() >= 3)
                .unwrap_or(false)
        })
        .await;
        wait_for("bob processes commit adding charlie (3 members)", || async {
            bob.get_group(&gid)
                .await
                .unwrap()
                .map(|g| g.members.len() >= 3)
                .unwrap_or(false)
        })
        .await;

        // 6. All 3 exchange MLS-encrypted group messages
        bob.send_text_message(&gid, "yo squad!", None, false)
            .await
            .unwrap();
        wait_for("charlie receives group message", || async {
            charlie.list_ordered_messages(&gid).await.unwrap().iter().any(|m| {
                matches!(&m.msg.content, ChatContent::Text { body, .. } if body == "yo squad!")
            })
        })
        .await;

        // 7. Large encrypted file (> INLINE_MEDIA_LIMIT = 48 KiB) transferred via chunk streaming!
        let large_file_path = dir_a.join("secret_payload.bin");
        let original_bytes: Vec<u8> = (0..100_000u32).map(|i| (i % 239) as u8).collect();
        tokio::fs::write(&large_file_path, &original_bytes)
            .await
            .unwrap();
        let sent_media = alice
            .send_file_attachment(&gid, &large_file_path, "big encrypted file")
            .await
            .unwrap();

        let ptr = match sent_media.msg.content {
            ChatContent::Text { attachments, .. } => attachments[0].clone(),
            _ => panic!("expected attachment"),
        };
        assert!(ptr.inline_ciphertext.is_none());

        let downloaded_ct = charlie.download_media(&ptr).await.unwrap();
        let decrypted = DecryptingReader::new(Cursor::new(&downloaded_ct), &ptr.file_key)
            .unwrap()
            .read_all()
            .unwrap();
        assert_eq!(decrypted, original_bytes);

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
        let _ = std::fs::remove_dir_all(dir_c);
    }

    #[tokio::test]
    async fn duplicate_handshake_requests_deduplicated_and_cleaned_up() {
        let (alice, dir_a) = spawn_peer("dup-alice").await;
        let (bob, dir_b) = spawn_peer("dup-bob").await;

        let bob_uri = bob.my_contact_uri().await.unwrap();
        // Send twice before Bob accepts.
        alice.start_handshake_by_uri(&bob_uri, "First try").await.unwrap();
        alice.start_handshake_by_uri(&bob_uri, "Second try").await.unwrap();
        wait_for("bob receives updated duplicate request", || async {
            bob.list_requests().await.unwrap().iter().any(|r| {
                r.status == RequestStatus::Pending && r.intro_message == "Second try"
            })
        })
        .await;

        let bob_pending: Vec<_> = bob
            .list_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.status == RequestStatus::Pending)
            .collect();
        assert_eq!(bob_pending.len(), 1, "Bob must only see 1 deduplicated request");
        assert_eq!(bob_pending[0].intro_message, "Second try");

        let alice_pending: Vec<_> = alice
            .list_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.status == RequestStatus::Pending)
            .collect();
        assert_eq!(alice_pending.len(), 1, "Alice must reuse outgoing request");

        // Accepting clears pending requests on both sides, and later sends are rejected cleanly.
        let _dm = bob.accept_handshake(&bob_pending[0].request_id).await.unwrap();
        wait_for("alice clears pending request after accept", || async {
            alice
                .list_requests()
                .await
                .unwrap()
                .iter()
                .all(|r| r.status != RequestStatus::Pending)
        })
        .await;

        assert!(bob
            .list_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.status != RequestStatus::Pending));
        assert!(alice
            .list_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.status != RequestStatus::Pending));
        assert!(alice.start_handshake_by_uri(&bob_uri, "Too late").await.is_err());

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[tokio::test]
    async fn media_stream_resumes_from_partial_file() {
        let (alice, dir_a) = spawn_peer("res-alice").await;
        let (bob, dir_b) = spawn_peer("res-bob").await;

        let bob_uri = bob.my_contact_uri().await.unwrap();
        alice.start_handshake_by_uri(&bob_uri, "hi").await.unwrap();
        wait_for("bob receives handshake", || async {
            !bob.list_requests().await.unwrap().is_empty()
        })
        .await;
        let rid = bob.list_requests().await.unwrap()[0].request_id;
        let dm = bob.accept_handshake(&rid).await.unwrap();
        wait_for("alice receives accepted DM", || async {
            alice.get_group(&dm).await.unwrap().is_some()
        })
        .await;

        let path = dir_a.join("big.bin");
        let original: Vec<u8> = (0..180_000u32).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&path, &original).await.unwrap();
        let sent = alice.send_file_attachment(&dm, &path, "resumable").await.unwrap();
        wait_for("bob receives media message", || async {
            !bob.list_ordered_messages(&dm).await.unwrap().is_empty()
        })
        .await;

        let ptr = match sent.msg.content {
            ChatContent::Text { attachments, .. } => attachments[0].clone(),
            _ => panic!("expected attachment"),
        };
        let alice_ct = alice.load_media_blob(&ptr.media_id).await.unwrap().unwrap();
        // Seed a partial `.scmf.part` file on Bob containing the first 50,000 bytes.
        let part_path = dir_b
            .join("encrypted_blobs")
            .join(format!("{}.scmf.part", hex::encode(ptr.media_id)));
        std::fs::write(&part_path, &alice_ct[..50_000]).unwrap();

        let full_ct = bob.download_media(&ptr).await.unwrap();
        assert_eq!(full_ct, alice_ct);
        assert!(!part_path.exists());
        let plain = DecryptingReader::new(Cursor::new(&full_ct), &ptr.file_key)
            .unwrap()
            .read_all()
            .unwrap();
        assert_eq!(plain, original);

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }
}
