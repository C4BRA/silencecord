use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arti_client::{config::TorClientConfigBuilder, BootstrapBehavior, TorClient};
use async_trait::async_trait;
use futures::StreamExt;
use safelog::DisplayRedacted;
use serde::{Deserialize, Serialize};
use silence_crypto::{IdentityKeys, KeychainStore, PublicIdentity};
use silence_protocol::{
    current_timestamp_ms, pack_payload, unpack_payload, verify_ledger_auth, DiscordGuildInfo,
    DiscordProfile, LedgerGuildDirectory, LedgerMemberEntry, LedgerRequest, LedgerResponse,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname, RunningOnionService};
use tor_rtcompat::PreferredRuntime;

use crate::discord_bot::{build_bot_invite_url, BotError, BotResult, DiscordBotApi};

pub const LEDGER_ONION_PORT: u16 = 9444;
const MAX_LEDGER_FRAME: usize = 4 * 1024 * 1024;
const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

#[derive(Clone, Debug)]
pub struct LedgerServerConfig {
    pub data_dir: PathBuf,
    pub official_guild_id: Option<String>,
    pub official_server_invite: Option<String>,
    pub bot_invite_url: Option<String>,
    pub dev_mock_guild: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredLedgerRecord {
    entry: LedgerMemberEntry,
    /// Guild IDs where this user has been verified as a member.
    guild_ids: HashSet<String>,
    /// Discord message IDs per guild (`guild_id -> msg_id`) for `#silence-ledger` sync.
    #[serde(default)]
    channel_msg_ids: HashMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedLedgerState {
    records: HashMap<String, StoredLedgerRecord>, // discord_id -> record
    pubkey_to_discord: HashMap<String, String>,   // hex(ed25519_pub) -> discord_id
    guild_channels: HashMap<String, String>,      // guild_id -> channel_id
}

#[async_trait]
pub trait GuildBackend: Send + Sync {
    async fn verify_oauth_user(
        &self,
        access_token: &str,
    ) -> BotResult<(DiscordProfile, Vec<DiscordGuildInfo>)>;
    async fn list_bot_guilds(&self) -> Vec<DiscordGuildInfo>;
    async fn is_guild_member(&self, guild_id: &str, user_id: &str) -> BotResult<bool>;
    async fn ensure_channel(&self, _guild_id: &str) -> Option<String> {
        None
    }
    async fn sync_entry_to_channel(
        &self,
        _channel_id: &str,
        _entry: &LedgerMemberEntry,
        _old_msg_id: Option<&str>,
    ) -> Option<String> {
        None
    }
    async fn remove_entry_from_channel(&self, _channel_id: &str, _msg_id: &str) {}
}

pub struct DiscordGuildBackend {
    pub api: Arc<DiscordBotApi>,
    pub bot_user_id: String,
    channels: RwLock<HashMap<String, String>>,
}

impl DiscordGuildBackend {
    pub fn new(api: Arc<DiscordBotApi>, bot_user_id: String) -> Self {
        Self {
            api,
            bot_user_id,
            channels: RwLock::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl GuildBackend for DiscordGuildBackend {
    async fn verify_oauth_user(
        &self,
        access_token: &str,
    ) -> BotResult<(DiscordProfile, Vec<DiscordGuildInfo>)> {
        self.api.verify_oauth_user(access_token).await
    }

    async fn list_bot_guilds(&self) -> Vec<DiscordGuildInfo> {
        let known = self.api.known_guilds().await;
        if !known.is_empty() {
            return known;
        }
        self.api.fetch_bot_guilds().await.unwrap_or_default()
    }

    async fn is_guild_member(&self, guild_id: &str, user_id: &str) -> BotResult<bool> {
        self.api.is_guild_member(guild_id, user_id).await
    }

    async fn ensure_channel(&self, guild_id: &str) -> Option<String> {
        if let Some(id) = self.channels.read().await.get(guild_id).cloned() {
            return Some(id);
        }
        match self.api.ensure_ledger_channel(guild_id, &self.bot_user_id).await {
            Ok(id) => {
                self.channels
                    .write()
                    .await
                    .insert(guild_id.to_string(), id.clone());
                Some(id)
            }
            Err(e) => {
                tracing::warn!("Could not ensure #silence-ledger in guild {guild_id}: {e}");
                None
            }
        }
    }

    async fn sync_entry_to_channel(
        &self,
        channel_id: &str,
        entry: &LedgerMemberEntry,
        old_msg_id: Option<&str>,
    ) -> Option<String> {
        if entry.discoverable {
            match self
                .api
                .upsert_channel_entry(channel_id, entry, old_msg_id)
                .await
            {
                Ok(id) => Some(id),
                Err(e) => {
                    tracing::warn!("Failed to upsert ledger entry in {channel_id}: {e}");
                    None
                }
            }
        } else {
            if let Some(old_id) = old_msg_id {
                let _ = self.api.delete_channel_entry(channel_id, old_id).await;
            }
            None
        }
    }

    async fn remove_entry_from_channel(&self, channel_id: &str, msg_id: &str) {
        let _ = self.api.delete_channel_entry(channel_id, msg_id).await;
    }
}

/// In-memory guild backend for `--dev-mock-guild` mode and deterministic E2E tests.
#[derive(Default)]
pub struct MockGuildBackend {
    guilds: RwLock<HashMap<String, DiscordGuildInfo>>,
    members: RwLock<HashMap<String, HashSet<String>>>,
    oauth_tokens: RwLock<HashMap<String, (DiscordProfile, Vec<DiscordGuildInfo>)>>,
}

impl MockGuildBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn add_guild(&self, guild: DiscordGuildInfo) {
        self.guilds.write().await.insert(guild.id.clone(), guild);
    }

    pub async fn set_membership(&self, guild_id: &str, user_id: &str) {
        self.members
            .write()
            .await
            .entry(guild_id.to_string())
            .or_default()
            .insert(user_id.to_string());
    }

    pub async fn register_oauth_token(
        &self,
        token: impl Into<String>,
        profile: DiscordProfile,
        guilds: Vec<DiscordGuildInfo>,
    ) {
        self.oauth_tokens
            .write()
            .await
            .insert(token.into(), (profile, guilds));
    }
}

#[async_trait]
impl GuildBackend for MockGuildBackend {
    async fn verify_oauth_user(
        &self,
        access_token: &str,
    ) -> BotResult<(DiscordProfile, Vec<DiscordGuildInfo>)> {
        if let Some(entry) = self.oauth_tokens.read().await.get(access_token).cloned() {
            return Ok(entry);
        }
        Err(BotError::Ws(
            "OAuth verification unavailable in mock guild mode (use DevRegisterMock)".into(),
        ))
    }

    async fn list_bot_guilds(&self) -> Vec<DiscordGuildInfo> {
        self.guilds.read().await.values().cloned().collect()
    }

    async fn is_guild_member(&self, guild_id: &str, user_id: &str) -> BotResult<bool> {
        Ok(self
            .members
            .read()
            .await
            .get(guild_id)
            .map(|set| set.contains(user_id))
            .unwrap_or(false))
    }
}

pub struct LedgerServer {
    bot_keys: IdentityKeys,
    backend: Arc<dyn GuildBackend>,
    config: LedgerServerConfig,
    state_path: PathBuf,
    state: Arc<std::sync::RwLock<PersistedLedgerState>>,
}

impl LedgerServer {
    pub fn new(
        config: LedgerServerConfig,
        backend: Arc<dyn GuildBackend>,
    ) -> std::io::Result<Arc<Self>> {
        std::fs::create_dir_all(&config.data_dir)?;
        let keychain = KeychainStore::new(&config.data_dir, "silencecord-bot", true);
        let bot_keys = keychain
            .load_or_create()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let state_path = config.data_dir.join("ledger_state.json");
        let initial_state = if state_path.exists() {
            std::fs::read_to_string(&state_path)
                .ok()
                .and_then(|s| serde_json::from_str::<PersistedLedgerState>(&s).ok())
                .unwrap_or_default()
        } else {
            PersistedLedgerState::default()
        };

        Ok(Arc::new(Self {
            bot_keys,
            backend,
            config,
            state_path,
            state: Arc::new(std::sync::RwLock::new(initial_state)),
        }))
    }

    pub fn bot_pubkey(&self) -> PublicIdentity {
        self.bot_keys.public_identity()
    }

    pub fn bot_invite_url_for(app_id: &str) -> String {
        build_bot_invite_url(app_id)
    }

    pub fn stats(&self) -> (usize, usize) {
        let g = self.state.read().ok();
        let (guilds, members) = g
            .map(|s| {
                let mut gset = HashSet::new();
                let mut mcount = 0usize;
                for rec in s.records.values() {
                    if rec.entry.discoverable {
                        mcount += 1;
                    }
                    for gid in &rec.guild_ids {
                        gset.insert(gid.clone());
                    }
                }
                (gset.len().max(s.guild_channels.len()), mcount)
            })
            .unwrap_or((0, 0));
        (guilds, members)
    }

    /// Re-hydrates local ledger state from `#silence-ledger` channels across all guilds
    /// the bot is currently in (e.g. after restarting on a fresh host).
    pub async fn hydrate_from_discord(&self, api: &DiscordBotApi, bot_user_id: &str) {
        let guilds = match api.fetch_bot_guilds().await {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("Could not list bot guilds during hydration: {e}");
                return;
            }
        };
        let bot_pub = self.bot_pubkey();
        let mut hydrated = 0usize;
        for guild in guilds {
            let channel_id = match api.ensure_ledger_channel(&guild.id, bot_user_id).await {
                Ok(id) => id,
                Err(e) => {
                    tracing::warn!(
                        "Skipping #silence-ledger hydration for {} ({}): {e}",
                        guild.name,
                        guild.id
                    );
                    continue;
                }
            };
            {
                if let Ok(mut st) = self.state.write() {
                    st.guild_channels
                        .insert(guild.id.clone(), channel_id.clone());
                }
            }
            if let Ok(entries) = api.load_channel_ledger(&channel_id).await {
                let mut st = match self.state.write() {
                    Ok(g) => g,
                    Err(_) => continue,
                };
                for (msg_id, entry) in entries {
                    if entry.verify(&bot_pub).is_err() || entry.card.verify().is_err() {
                        continue;
                    }
                    let discord_id = entry.discord_id.clone();
                    let pk_hex = hex::encode(entry.card.pub_identity.ed25519_pub);
                    let rec = st
                        .records
                        .entry(discord_id.clone())
                        .or_insert_with(|| StoredLedgerRecord {
                            entry: entry.clone(),
                            guild_ids: HashSet::new(),
                            channel_msg_ids: HashMap::new(),
                        });
                    if entry.updated_at_ms >= rec.entry.updated_at_ms {
                        rec.entry = entry;
                    }
                    rec.guild_ids.insert(guild.id.clone());
                    rec.channel_msg_ids.insert(guild.id.clone(), msg_id);
                    st.pubkey_to_discord.insert(pk_hex, discord_id);
                    hydrated += 1;
                }
            }
        }
        self.persist_state();
        tracing::info!("Hydrated {hydrated} ledger entry reference(s) from Discord");
    }

    fn persist_state(&self) {
        if let Ok(st) = self.state.read() {
            if let Ok(json) = serde_json::to_string_pretty(&*st) {
                let _ = std::fs::write(&self.state_path, json);
            }
        }
    }

    fn check_timestamp(timestamp_ms: u64) -> Result<(), String> {
        let now = current_timestamp_ms();
        let diff = now.abs_diff(timestamp_ms);
        if diff > MAX_CLOCK_SKEW_MS {
            return Err("Request timestamp outside allowed ±5m window".into());
        }
        Ok(())
    }

    pub async fn handle_request(&self, req: LedgerRequest) -> LedgerResponse {
        match req {
            LedgerRequest::Ping => LedgerResponse::Pong {
                bot_pubkey: self.bot_pubkey(),
                timestamp_ms: current_timestamp_ms(),
            },
            LedgerRequest::Register {
                oauth_access_token,
                card,
                discoverable,
                timestamp_ms,
                signature,
            } => {
                if let Err(e) = Self::check_timestamp(timestamp_ms) {
                    return LedgerResponse::Error(e);
                }
                if card.verify().is_err() {
                    return LedgerResponse::Error("Invalid DiscoveryCard signature".into());
                }
                let ctx = [u8::from(discoverable)];
                if verify_ledger_auth(
                    &card.pub_identity,
                    "register",
                    &ctx,
                    timestamp_ms,
                    &signature,
                )
                .is_err()
                {
                    return LedgerResponse::Error("Invalid ledger register signature".into());
                }

                let (profile, user_guilds) = match self
                    .backend
                    .verify_oauth_user(&oauth_access_token)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        return LedgerResponse::Error(format!(
                            "Discord OAuth verification failed: {e}"
                        ));
                    }
                };

                self.upsert_verified_member(
                    profile,
                    user_guilds,
                    card,
                    discoverable,
                    false,
                )
                .await
            }
            LedgerRequest::DevRegisterMock {
                discord_id,
                username,
                global_name,
                guild_ids,
                card,
                discoverable,
                timestamp_ms,
                signature,
            } => {
                if !self.config.dev_mock_guild {
                    return LedgerResponse::Error(
                        "DevRegisterMock is disabled (restart bot with --dev-mock-guild)".into(),
                    );
                }
                if let Err(e) = Self::check_timestamp(timestamp_ms) {
                    return LedgerResponse::Error(e);
                }
                if card.verify().is_err() {
                    return LedgerResponse::Error("Invalid DiscoveryCard signature".into());
                }
                let ctx = [u8::from(discoverable)];
                if verify_ledger_auth(
                    &card.pub_identity,
                    "dev_register",
                    &ctx,
                    timestamp_ms,
                    &signature,
                )
                .is_err()
                {
                    return LedgerResponse::Error("Invalid dev register signature".into());
                }

                let profile = DiscordProfile {
                    discord_id,
                    username,
                    global_name,
                    avatar_hash: None,
                };
                let user_guilds = guild_ids
                    .into_iter()
                    .map(|id| DiscordGuildInfo {
                        name: format!("Mock Guild {id}"),
                        id,
                        icon_hash: None,
                    })
                    .collect();

                self.upsert_verified_member(profile, user_guilds, card, discoverable, true)
                    .await
            }
            LedgerRequest::SetDiscoverable {
                pub_identity,
                discoverable,
                timestamp_ms,
                signature,
            } => {
                if let Err(e) = Self::check_timestamp(timestamp_ms) {
                    return LedgerResponse::Error(e);
                }
                let ctx = [u8::from(discoverable)];
                if verify_ledger_auth(
                    &pub_identity,
                    "set_discoverable",
                    &ctx,
                    timestamp_ms,
                    &signature,
                )
                .is_err()
                {
                    return LedgerResponse::Error("Invalid SetDiscoverable signature".into());
                }

                let pk_hex = hex::encode(pub_identity.ed25519_pub);
                let sync_jobs: Vec<(String, Option<String>, LedgerMemberEntry)> = {
                    let mut st = match self.state.write() {
                        Ok(g) => g,
                        Err(_) => return LedgerResponse::Error("State lock poisoned".into()),
                    };
                    let Some(discord_id) = st.pubkey_to_discord.get(&pk_hex).cloned() else {
                        return LedgerResponse::Error(
                            "Public key is not registered in this ledger".into(),
                        );
                    };
                    let Some(rec) = st.records.get_mut(&discord_id) else {
                        return LedgerResponse::Error("Member record not found".into());
                    };
                    rec.entry.discoverable = discoverable;
                    rec.entry.updated_at_ms = current_timestamp_ms();
                    if let Err(e) = rec.entry.sign(&self.bot_keys) {
                        return LedgerResponse::Error(format!("Sign error: {e}"));
                    }
                    let entry_clone = rec.entry.clone();
                    let jobs = rec
                        .guild_ids
                        .iter()
                        .map(|gid| (gid.clone(), rec.channel_msg_ids.get(gid).cloned(), entry_clone.clone()))
                        .collect();
                    jobs
                };

                self.persist_state();
                for (gid, old_msg_id, entry) in sync_jobs {
                    if let Some(ch_id) = self.backend.ensure_channel(&gid).await {
                        let new_msg = self
                            .backend
                            .sync_entry_to_channel(&ch_id, &entry, old_msg_id.as_deref())
                            .await;
                        if let Ok(mut st) = self.state.write() {
                            if let Some(rec) = st.records.get_mut(&entry.discord_id) {
                                if let Some(mid) = new_msg {
                                    rec.channel_msg_ids.insert(gid, mid);
                                } else if !discoverable {
                                    rec.channel_msg_ids.remove(&gid);
                                }
                            }
                        }
                    }
                }
                self.persist_state();
                LedgerResponse::Ok
            }
            LedgerRequest::FetchDirectory {
                oauth_access_token,
                pub_identity,
                guild_ids,
                timestamp_ms,
                signature,
            } => {
                if let Err(e) = Self::check_timestamp(timestamp_ms) {
                    return LedgerResponse::Error(e);
                }
                let ctx = guild_ids.join(",");
                if verify_ledger_auth(
                    &pub_identity,
                    "fetch_directory",
                    ctx.as_bytes(),
                    timestamp_ms,
                    &signature,
                )
                .is_err()
                {
                    return LedgerResponse::Error("Invalid FetchDirectory signature".into());
                }

                // Identify the caller and optionally refresh their verified guild list from OAuth.
                let (caller_discord_id, oauth_guilds) = if let Some(tok) = oauth_access_token {
                    match self.backend.verify_oauth_user(&tok).await {
                        Ok((profile, guilds)) => (Some(profile.discord_id), Some(guilds)),
                        Err(e) => {
                            return LedgerResponse::Error(format!(
                                "OAuth token verification failed: {e}"
                            ));
                        }
                    }
                } else {
                    let pk_hex = hex::encode(pub_identity.ed25519_pub);
                    let id = self
                        .state
                        .read()
                        .ok()
                        .and_then(|st| st.pubkey_to_discord.get(&pk_hex).cloned());
                    (id, None)
                };

                let Some(caller_id) = caller_discord_id else {
                    return LedgerResponse::Error(
                        "Caller is not registered with this ledger yet".into(),
                    );
                };

                let bot_guilds = self.backend.list_bot_guilds().await;
                let bot_guild_map: HashMap<String, DiscordGuildInfo> = bot_guilds
                    .into_iter()
                    .map(|g| (g.id.clone(), g))
                    .collect();

                if let Some(ref og) = oauth_guilds {
                    if let Ok(mut st) = self.state.write() {
                        if let Some(rec) = st.records.get_mut(&caller_id) {
                            rec.guild_ids = og
                                .iter()
                                .filter(|g| bot_guild_map.contains_key(&g.id))
                                .map(|g| g.id.clone())
                                .collect();
                        }
                    }
                }

                let target_guild_ids: Vec<String> = if guild_ids.is_empty() {
                    if let Some(ref og) = oauth_guilds {
                        og.iter()
                            .filter(|g| bot_guild_map.contains_key(&g.id))
                            .map(|g| g.id.clone())
                            .collect()
                    } else {
                        self.state
                            .read()
                            .ok()
                            .and_then(|st| {
                                st.records
                                    .get(&caller_id)
                                    .map(|r| r.guild_ids.iter().cloned().collect())
                            })
                            .unwrap_or_default()
                    }
                } else {
                    guild_ids
                        .into_iter()
                        .filter(|gid| bot_guild_map.contains_key(gid))
                        .collect()
                };

                let mut directories = Vec::new();
                let now = current_timestamp_ms();
                for gid in target_guild_ids {
                    // Strict isolation: verify caller is currently a member of THIS exact guild!
                    let caller_ok = self
                        .backend
                        .is_guild_member(&gid, &caller_id)
                        .await
                        .unwrap_or(false);
                    if !caller_ok {
                        continue;
                    }
                    let candidates: Vec<LedgerMemberEntry> = self
                        .state
                        .read()
                        .ok()
                        .map(|st| {
                            st.records
                                .values()
                                .filter(|r| r.entry.discoverable && r.guild_ids.contains(&gid))
                                .map(|r| r.entry.clone())
                                .collect()
                        })
                        .unwrap_or_default();

                    let mut verified_members = Vec::new();
                    for entry in candidates {
                        // Also verify each listed member is still in the guild (60s TTL cache).
                        if self
                            .backend
                            .is_guild_member(&gid, &entry.discord_id)
                            .await
                            .unwrap_or(false)
                        {
                            verified_members.push(entry);
                        }
                    }
                    verified_members.sort_by_key(|m| m.display_name().to_lowercase());
                    if let Some(info) = bot_guild_map.get(&gid) {
                        directories.push(LedgerGuildDirectory {
                            guild_id: info.id.clone(),
                            guild_name: info.name.clone(),
                            guild_icon_hash: info.icon_hash.clone(),
                            members: verified_members,
                            synced_at_ms: now,
                        });
                    }
                }
                directories.sort_by(|a, b| a.guild_name.to_lowercase().cmp(&b.guild_name.to_lowercase()));

                LedgerResponse::Directory {
                    directories,
                    bot_pubkey: self.bot_pubkey(),
                    official_server_invite: self.config.official_server_invite.clone(),
                    bot_invite_url: self.config.bot_invite_url.clone(),
                }
            }
        }
    }

    async fn upsert_verified_member(
        &self,
        profile: DiscordProfile,
        user_guilds: Vec<DiscordGuildInfo>,
        mut card: silence_protocol::DiscoveryCard,
        discoverable: bool,
        allow_all_guilds_in_mock: bool,
    ) -> LedgerResponse {
        // Ensure card profile matches the verified Discord identity (never trust self-asserted handles).
        card.profile = Some(profile.clone());

        let bot_guilds: HashSet<String> = self
            .backend
            .list_bot_guilds()
            .await
            .into_iter()
            .map(|g| g.id)
            .collect();
        let shared_guilds: HashSet<String> = user_guilds
            .into_iter()
            .filter(|g| allow_all_guilds_in_mock || bot_guilds.contains(&g.id))
            .map(|g| g.id)
            .collect();

        // If `allow_all_guilds_in_mock`, intersect with known bot guilds if non-empty.
        let final_guilds: HashSet<String> = if allow_all_guilds_in_mock && !bot_guilds.is_empty() {
            shared_guilds
                .into_iter()
                .filter(|gid| bot_guilds.contains(gid))
                .collect()
        } else {
            shared_guilds
        };

        let mut entry = LedgerMemberEntry {
            discord_id: profile.discord_id.clone(),
            username: profile.username.clone(),
            global_name: profile.global_name.clone(),
            avatar_hash: profile.avatar_hash.clone(),
            card,
            discoverable,
            updated_at_ms: current_timestamp_ms(),
            ledger_signature: Vec::new(),
        };
        if let Err(e) = entry.sign(&self.bot_keys) {
            return LedgerResponse::Error(format!("Failed to attest entry: {e}"));
        }

        let pk_hex = hex::encode(entry.card.pub_identity.ed25519_pub);
        let (removed_guilds, sync_jobs) = {
            let mut st = match self.state.write() {
                Ok(g) => g,
                Err(_) => return LedgerResponse::Error("State lock poisoned".into()),
            };
            let prev_record = st.records.get(&profile.discord_id).cloned();
            let prev_channels = prev_record
                .as_ref()
                .map(|r| r.channel_msg_ids.clone())
                .unwrap_or_default();
            let prev_guilds = prev_record
                .as_ref()
                .map(|r| r.guild_ids.clone())
                .unwrap_or_default();

            let removed: Vec<(String, String)> = prev_guilds
                .difference(&final_guilds)
                .filter_map(|gid| prev_channels.get(gid).map(|mid| (gid.clone(), mid.clone())))
                .collect();

            let jobs: Vec<(String, Option<String>)> = final_guilds
                .iter()
                .map(|gid| (gid.clone(), prev_channels.get(gid).cloned()))
                .collect();

            if let Some(prev) = prev_record {
                let old_pk_hex = hex::encode(prev.entry.card.pub_identity.ed25519_pub);
                if old_pk_hex != pk_hex {
                    st.pubkey_to_discord.remove(&old_pk_hex);
                }
            }
            st.pubkey_to_discord
                .insert(pk_hex, profile.discord_id.clone());
            st.records.insert(
                profile.discord_id.clone(),
                StoredLedgerRecord {
                    entry: entry.clone(),
                    guild_ids: final_guilds.clone(),
                    channel_msg_ids: prev_channels,
                },
            );
            (removed, jobs)
        };

        self.persist_state();

        for (gid, old_mid) in removed_guilds {
            if let Some(ch_id) = self.backend.ensure_channel(&gid).await {
                self.backend.remove_entry_from_channel(&ch_id, &old_mid).await;
            }
        }
        for (gid, old_mid) in sync_jobs {
            if let Some(ch_id) = self.backend.ensure_channel(&gid).await {
                let new_mid = self
                    .backend
                    .sync_entry_to_channel(&ch_id, &entry, old_mid.as_deref())
                    .await;
                if let Ok(mut st) = self.state.write() {
                    if let Some(rec) = st.records.get_mut(&entry.discord_id) {
                        if let Some(mid) = new_mid {
                            rec.channel_msg_ids.insert(gid, mid);
                        } else if !discoverable {
                            rec.channel_msg_ids.remove(&gid);
                        }
                    }
                }
            }
        }
        self.persist_state();

        LedgerResponse::Registered {
            discord_id: profile.discord_id,
            username: profile.username,
            guild_count: final_guilds.len(),
            bot_pubkey: self.bot_pubkey(),
            official_server_invite: self.config.official_server_invite.clone(),
            bot_invite_url: self.config.bot_invite_url.clone(),
        }
    }

    pub async fn serve_tcp(self: &Arc<Self>, port: u16) -> std::io::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let local_addr = listener.local_addr()?;
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let srv_c = Arc::clone(&srv);
                tokio::spawn(async move {
                    if let Ok(req) = read_ledger_request(&mut stream).await {
                        let resp = srv_c.handle_request(req).await;
                        let _ = write_ledger_response(&mut stream, &resp).await;
                    }
                });
            }
        });
        Ok(local_addr)
    }

    pub async fn serve_tor(
        self: &Arc<Self>,
        data_dir: &Path,
    ) -> BotResult<(String, Arc<TorClient<PreferredRuntime>>, Arc<RunningOnionService>)> {
        let state_dir = data_dir.join("tor_state");
        let cache_dir = data_dir.join("tor_cache");
        std::fs::create_dir_all(&state_dir).map_err(|e| BotError::Ws(e.to_string()))?;
        std::fs::create_dir_all(&cache_dir).map_err(|e| BotError::Ws(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [data_dir, state_dir.as_path(), cache_dir.as_path()] {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }

        silence_net::init_tls_provider();
        let config = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir)
            .build()
            .map_err(|e| BotError::Ws(format!("tor config build: {e}")))?;
        let runtime = PreferredRuntime::current()
            .map_err(|e| BotError::Ws(format!("tor runtime init: {e}")))?;
        let client = TorClient::with_runtime(runtime)
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped()
            .map_err(|e| BotError::Ws(format!("arti create_unbootstrapped: {e}")))?;

        let mut events = client.bootstrap_events();
        let log_handle = tokio::spawn(async move {
            let mut last_pct = 255u8;
            while let Some(st) = events.next().await {
                let pct = (st.as_frac().clamp(0.0, 1.0) * 100.0).round() as u8;
                if pct != last_pct && (pct == 100 || pct.saturating_sub(last_pct) >= 15 || last_pct == 255) {
                    last_pct = pct;
                    tracing::info!("Tor bootstrap {pct}% — {st}");
                }
                if st.ready_for_traffic() {
                    break;
                }
            }
        });

        client
            .bootstrap()
            .await
            .map_err(|e| BotError::Ws(format!("tor bootstrap failed: {e:#}")))?;
        let _ = log_handle.await;

        let nickname: HsNickname = "silencecord-ledger"
            .parse()
            .map_err(|e| BotError::Ws(format!("invalid hs nickname: {e}")))?;
        let hs_config = OnionServiceConfigBuilder::default()
            .nickname(nickname)
            .build()
            .map_err(|e| BotError::Ws(format!("onion config: {e}")))?;
        let (onion_service, rend_requests) = client
            .launch_onion_service(hs_config)
            .map_err(|e| BotError::Ws(format!("launch onion service: {e}")))?
            .ok_or_else(|| BotError::Ws("onion service disabled in config".into()))?;
        let hs_id = onion_service
            .onion_address()
            .ok_or_else(|| BotError::Ws("onion address unavailable".into()))?;
        let onion_addr = format!("{}:{LEDGER_ONION_PORT}", hs_id.display_unredacted());

        let srv = Arc::clone(self);
        tokio::spawn(async move {
            let mut stream_reqs = handle_rend_requests(rend_requests);
            while let Some(stream_req) = stream_reqs.next().await {
                let srv_c = Arc::clone(&srv);
                tokio::spawn(async move {
                    if let Ok(mut data_stream) = stream_req.accept(Connected::new_empty()).await {
                        if let Ok(req) = read_ledger_request(&mut data_stream).await {
                            let resp = srv_c.handle_request(req).await;
                            let _ = write_ledger_response(&mut data_stream, &resp).await;
                        }
                    }
                });
            }
        });

        Ok((onion_addr, client, onion_service))
    }
}

/// Waits until a `RunningOnionService` reports `is_fully_reachable()` or `timeout` elapses.
pub async fn wait_until_onion_reachable(
    onion: &RunningOnionService,
    timeout: std::time::Duration,
) -> bool {
    if onion.status().state().is_fully_reachable() {
        return true;
    }
    let mut events = onion.status_events();
    tokio::time::timeout(timeout, async {
        while let Some(st) = events.next().await {
            if st.state().is_fully_reachable() {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> std::io::Result<()> {
    let payload = pack_payload(value).map_err(|e| std::io::Error::other(e.to_string()))?;
    if payload.len() > MAX_LEDGER_FRAME {
        return Err(std::io::Error::other("ledger frame exceeds 4 MiB"));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&payload).await?;
    writer.flush().await
}

async fn read_frame<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> std::io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_LEDGER_FRAME {
        return Err(std::io::Error::other(format!(
            "invalid ledger frame length: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    unpack_payload(&buf).map_err(|e| std::io::Error::other(e.to_string()))
}

pub async fn write_ledger_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &LedgerRequest,
) -> std::io::Result<()> {
    write_frame(writer, req).await
}

pub async fn read_ledger_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<LedgerRequest> {
    read_frame(reader).await
}

pub async fn write_ledger_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &LedgerResponse,
) -> std::io::Result<()> {
    write_frame(writer, resp).await
}

pub async fn read_ledger_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<LedgerResponse> {
    read_frame(reader).await
}
