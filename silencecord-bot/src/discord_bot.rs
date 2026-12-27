use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use silence_protocol::{
    current_timestamp_ms, pack_payload, unpack_payload, DiscordGuildInfo, DiscordProfile,
    LedgerMemberEntry,
};
use tokio::sync::RwLock;
use tokio_tungstenite::tungstenite::Message;

const DISCORD_API_BASE: &str = "https://discord.com/api/v10";
const DISCORD_GATEWAY_URL: &str = "wss://gateway.discord.gg/?v=10&encoding=json";
const MEMBER_CACHE_TTL_MS: u64 = 60_000;
pub const LEDGER_CHANNEL_NAME: &str = "silence-ledger";
const LEDGER_PREFIX: &str = "sc-ledger-v1:";

/// Bot permission bitmask:
/// MANAGE_CHANNELS (16) | VIEW_CHANNEL (1024) | SEND_MESSAGES (2048) |
/// MANAGE_MESSAGES (8192) | READ_MESSAGE_HISTORY (65536) | MANAGE_ROLES (268435456)
pub const BOT_PERMISSIONS_BITMASK: u64 = 268_512_272;

pub fn build_bot_invite_url(app_id: &str) -> String {
    format!(
        "https://discord.com/oauth2/authorize?client_id={}&permissions={}&scope=bot%20applications.commands",
        app_id.trim(),
        BOT_PERMISSIONS_BITMASK
    )
}

#[derive(Debug, thiserror::Error)]
pub enum BotError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Discord API error ({status}): {body}")]
    DiscordApi { status: u16, body: String },
    #[error("protocol error: {0}")]
    Protocol(#[from] silence_protocol::ProtocolError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("WebSocket error: {0}")]
    Ws(String),
}

pub type BotResult<T> = std::result::Result<T, BotError>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscordUser {
    pub id: String,
    pub username: String,
    pub global_name: Option<String>,
    pub avatar: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct ApiGuild {
    id: String,
    name: String,
    icon: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct ApiChannel {
    id: String,
    name: Option<String>,
    #[serde(rename = "type")]
    channel_type: u8,
}

#[derive(Clone, Debug, Deserialize)]
struct ApiMessage {
    id: String,
    content: String,
}

/// Official Discord Bot REST + Gateway client.
/// Uses the `GUILDS` intent only (1 << 0) — zero message-content reading outside
/// the bot's own `#silence-ledger` channel.
#[derive(Clone)]
pub struct DiscordBotApi {
    http: reqwest::Client,
    token: String,
    /// Cache of `(guild_id, user_id) -> (is_member, checked_at_ms)` with 60s TTL.
    member_cache: Arc<RwLock<HashMap<(String, String), (bool, u64)>>>,
    /// Tracks guilds seen over REST or Gateway.
    known_guilds: Arc<RwLock<HashMap<String, DiscordGuildInfo>>>,
}

impl DiscordBotApi {
    pub fn new(token: String) -> Self {
        Self {
            http: reqwest::Client::new(),
            token: token.trim().to_string(),
            member_cache: Arc::new(RwLock::new(HashMap::new())),
            known_guilds: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn auth_header(&self) -> String {
        format!("Bot {}", self.token)
    }

    pub async fn fetch_bot_user(&self) -> BotResult<DiscordUser> {
        let resp = self
            .http
            .get(format!("{DISCORD_API_BASE}/users/@me"))
            .header("Authorization", self.auth_header())
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    pub async fn fetch_bot_guilds(&self) -> BotResult<Vec<DiscordGuildInfo>> {
        let resp = self
            .http
            .get(format!("{DISCORD_API_BASE}/users/@me/guilds"))
            .header("Authorization", self.auth_header())
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let raw: Vec<ApiGuild> = resp.json().await?;
        let guilds: Vec<DiscordGuildInfo> = raw
            .into_iter()
            .map(|g| DiscordGuildInfo {
                id: g.id,
                name: g.name,
                icon_hash: g.icon,
            })
            .collect();
        let mut cache = self.known_guilds.write().await;
        for g in &guilds {
            cache.insert(g.id.clone(), g.clone());
        }
        Ok(guilds)
    }

    pub async fn known_guilds(&self) -> Vec<DiscordGuildInfo> {
        self.known_guilds.read().await.values().cloned().collect()
    }

    /// Strict membership verification with a 60s TTL cache so users who leave a
    /// Discord server are promptly evicted from that server's phonebook.
    pub async fn is_guild_member(&self, guild_id: &str, user_id: &str) -> BotResult<bool> {
        let now = current_timestamp_ms();
        let key = (guild_id.to_string(), user_id.to_string());
        if let Some((present, checked_at)) = self.member_cache.read().await.get(&key).copied() {
            if now.saturating_sub(checked_at) < MEMBER_CACHE_TTL_MS {
                return Ok(present);
            }
        }
        let resp = self
            .http
            .get(format!(
                "{DISCORD_API_BASE}/guilds/{guild_id}/members/{user_id}"
            ))
            .header("Authorization", self.auth_header())
            .send()
            .await?;
        let is_member = match resp.status().as_u16() {
            200 => true,
            404 => false,
            status => {
                return Err(BotError::DiscordApi {
                    status,
                    body: resp.text().await.unwrap_or_default(),
                });
            }
        };
        self.member_cache
            .write()
            .await
            .insert(key, (is_member, now));
        Ok(is_member)
    }

    /// Ensures the server contains a read-only `#silence-ledger` text channel owned by the bot.
    pub async fn ensure_ledger_channel(&self, guild_id: &str, bot_user_id: &str) -> BotResult<String> {
        let resp = self
            .http
            .get(format!("{DISCORD_API_BASE}/guilds/{guild_id}/channels"))
            .header("Authorization", self.auth_header())
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let channels: Vec<ApiChannel> = resp.json().await?;
        if let Some(ch) = channels
            .into_iter()
            .find(|c| c.channel_type == 0 && c.name.as_deref() == Some(LEDGER_CHANNEL_NAME))
        {
            return Ok(ch.id);
        }

        // Create locked-down `#silence-ledger` channel (humans can't clutter it; bot can manage it).
        let payload = json!({
            "name": LEDGER_CHANNEL_NAME,
            "type": 0,
            "topic": "SilenceCord federated public-key ledger. Managed automatically by silencecord-bot — do not post here.",
            "permission_overwrites": [
                {
                    "id": guild_id,
                    "type": 0,
                    "allow": "0",
                    "deny": "3072"
                },
                {
                    "id": bot_user_id,
                    "type": 1,
                    "allow": "76800",
                    "deny": "0"
                }
            ]
        });
        let create_resp = self
            .http
            .post(format!("{DISCORD_API_BASE}/guilds/{guild_id}/channels"))
            .header("Authorization", self.auth_header())
            .json(&payload)
            .send()
            .await?;
        if !create_resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: create_resp.status().as_u16(),
                body: create_resp.text().await.unwrap_or_default(),
            });
        }
        let created: ApiChannel = create_resp.json().await?;
        Ok(created.id)
    }

    pub async fn load_channel_ledger(&self, channel_id: &str) -> BotResult<Vec<(String, LedgerMemberEntry)>> {
        let mut out = Vec::new();
        let mut before: Option<String> = None;
        loop {
            let mut url = format!("{DISCORD_API_BASE}/channels/{channel_id}/messages?limit=100");
            if let Some(ref b) = before {
                url.push_str(&format!("&before={b}"));
            }
            let resp = self
                .http
                .get(&url)
                .header("Authorization", self.auth_header())
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(BotError::DiscordApi {
                    status: resp.status().as_u16(),
                    body: resp.text().await.unwrap_or_default(),
                });
            }
            let msgs: Vec<ApiMessage> = resp.json().await?;
            if msgs.is_empty() {
                break;
            }
            let count = msgs.len();
            before = msgs.last().map(|m| m.id.clone());
            for msg in msgs {
                if let Some(b64) = msg.content.strip_prefix(LEDGER_PREFIX) {
                    if let Ok(raw) = BASE64.decode(b64.trim()) {
                        if let Ok(entry) = unpack_payload::<LedgerMemberEntry>(&raw) {
                            out.push((msg.id, entry));
                        }
                    }
                }
            }
            if count < 100 {
                break;
            }
        }
        Ok(out)
    }

    pub async fn upsert_channel_entry(
        &self,
        channel_id: &str,
        entry: &LedgerMemberEntry,
        old_msg_id: Option<&str>,
    ) -> BotResult<String> {
        let packed = pack_payload(entry)?;
        let content = format!("{LEDGER_PREFIX}{}", BASE64.encode(packed));
        if content.len() > 2000 {
            return Err(BotError::Ws(format!(
                "ledger entry exceeds Discord 2000-char message limit ({})",
                content.len()
            )));
        }
        let resp = self
            .http
            .post(format!("{DISCORD_API_BASE}/channels/{channel_id}/messages"))
            .header("Authorization", self.auth_header())
            .json(&json!({ "content": content }))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let created: ApiMessage = resp.json().await?;
        if let Some(old_id) = old_msg_id {
            let _ = self.delete_channel_entry(channel_id, old_id).await;
        }
        Ok(created.id)
    }

    pub async fn delete_channel_entry(&self, channel_id: &str, msg_id: &str) -> BotResult<()> {
        let resp = self
            .http
            .delete(format!(
                "{DISCORD_API_BASE}/channels/{channel_id}/messages/{msg_id}"
            ))
            .header("Authorization", self.auth_header())
            .send()
            .await?;
        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            return Err(BotError::DiscordApi {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    pub async fn register_slash_commands(&self, app_id: &str) -> BotResult<()> {
        let commands = json!([
            {
                "name": "ledger-status",
                "description": "Show SilenceCord ledger bot status, .onion address, and how to connect"
            }
        ]);
        let resp = self
            .http
            .put(format!("{DISCORD_API_BASE}/applications/{app_id}/commands"))
            .header("Authorization", self.auth_header())
            .json(&commands)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    /// Validates a short-lived user OAuth2 access token (`identify guilds`) directly
    /// against Discord's official REST API. The token is never stored or logged.
    pub async fn verify_oauth_user(
        &self,
        access_token: &str,
    ) -> BotResult<(DiscordProfile, Vec<DiscordGuildInfo>)> {
        let me_resp = self
            .http
            .get(format!("{DISCORD_API_BASE}/users/@me"))
            .bearer_auth(access_token)
            .send()
            .await?;
        if !me_resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: me_resp.status().as_u16(),
                body: me_resp.text().await.unwrap_or_default(),
            });
        }
        let me: DiscordUser = me_resp.json().await?;

        let guilds_resp = self
            .http
            .get(format!("{DISCORD_API_BASE}/users/@me/guilds"))
            .bearer_auth(access_token)
            .send()
            .await?;
        if !guilds_resp.status().is_success() {
            return Err(BotError::DiscordApi {
                status: guilds_resp.status().as_u16(),
                body: guilds_resp.text().await.unwrap_or_default(),
            });
        }
        let raw_guilds: Vec<ApiGuild> = guilds_resp.json().await?;
        let guilds = raw_guilds
            .into_iter()
            .map(|g| DiscordGuildInfo {
                id: g.id,
                name: g.name,
                icon_hash: g.icon,
            })
            .collect();

        Ok((
            DiscordProfile {
                discord_id: me.id,
                username: me.username,
                global_name: me.global_name,
                avatar_hash: me.avatar,
            },
            guilds,
        ))
    }

    /// Minimal Discord Gateway WS loop (`GUILDS` intent only) handling Heartbeat ACK,
    /// `GUILD_CREATE`/`GUILD_DELETE`, bot status presence, and `/ledger-status` replies.
    pub fn spawn_gateway_loop(
        self: Arc<Self>,
        ledger_addr: String,
        stats_fn: Arc<dyn Fn() -> (usize, usize) + Send + Sync>,
    ) {
        tokio::spawn(async move {
            loop {
                if let Err(e) = self.run_gateway_once(&ledger_addr, stats_fn.as_ref()).await {
                    tracing::warn!("Discord gateway disconnected: {e}; reconnecting in 10s");
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }

    async fn run_gateway_once(
        &self,
        ledger_addr: &str,
        stats_fn: &(dyn Fn() -> (usize, usize) + Send + Sync),
    ) -> BotResult<()> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(DISCORD_GATEWAY_URL)
            .await
            .map_err(|e| BotError::Ws(e.to_string()))?;
        let (mut write, mut read) = ws_stream.split();

        let hello_raw = read
            .next()
            .await
            .ok_or_else(|| BotError::Ws("gateway closed before Hello".into()))?
            .map_err(|e| BotError::Ws(e.to_string()))?;
        let hello: serde_json::Value = match hello_raw {
            Message::Text(t) => serde_json::from_str(&t)?,
            _ => return Err(BotError::Ws("expected text Hello payload".into())),
        };
        let hb_ms = hello["d"]["heartbeat_interval"].as_u64().unwrap_or(41_250);

        // Identify with ONLY `GUILDS` intent (1 << 0 = 1).
        let identify = json!({
            "op": 2,
            "d": {
                "token": self.token,
                "intents": 1,
                "properties": {
                    "os": std::env::consts::OS,
                    "browser": "silencecord-bot",
                    "device": "silencecord-bot"
                },
                "presence": {
                    "activities": [{
                        "name": "SilenceCord Ledger",
                        "type": 3
                    }],
                    "status": "online",
                    "afk": false
                }
            }
        });
        write
            .send(Message::Text(identify.to_string().into()))
            .await
            .map_err(|e| BotError::Ws(e.to_string()))?;

        let mut hb_interval = tokio::time::interval(Duration::from_millis(hb_ms));
        hb_interval.tick().await;
        let mut last_seq: Option<u64> = None;
        let mut hb_acked = true;

        loop {
            tokio::select! {
                _ = hb_interval.tick() => {
                    if !hb_acked {
                        return Err(BotError::Ws("missed heartbeat ACK".into()));
                    }
                    hb_acked = false;
                    let hb = json!({ "op": 1, "d": last_seq });
                    write
                        .send(Message::Text(hb.to_string().into()))
                        .await
                        .map_err(|e| BotError::Ws(e.to_string()))?;
                }
                msg_opt = read.next() => {
                    let Some(msg_res) = msg_opt else {
                        return Err(BotError::Ws("gateway stream ended".into()));
                    };
                    let msg = msg_res.map_err(|e| BotError::Ws(e.to_string()))?;
                    let Message::Text(text) = msg else {
                        continue;
                    };
                    let payload: serde_json::Value = match serde_json::from_str(&text) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if let Some(s) = payload["s"].as_u64() {
                        last_seq = Some(s);
                    }
                    let op = payload["op"].as_u64().unwrap_or(99);
                    match op {
                        11 => hb_acked = true,
                        1 => {
                            let hb = json!({ "op": 1, "d": last_seq });
                            let _ = write.send(Message::Text(hb.to_string().into())).await;
                        }
                        7 | 9 => {
                            return Err(BotError::Ws(format!("gateway requested reconnect (op={op})")));
                        }
                        0 => {
                            let event = payload["t"].as_str().unwrap_or("");
                            let d = &payload["d"];
                            match event {
                                "READY" => {
                                    tracing::info!("Discord gateway READY (GUILDS intent active)");
                                }
                                "GUILD_CREATE" => {
                                    if let (Some(id), Some(name)) =
                                        (d["id"].as_str(), d["name"].as_str())
                                    {
                                        let info = DiscordGuildInfo {
                                            id: id.to_string(),
                                            name: name.to_string(),
                                            icon_hash: d["icon"].as_str().map(str::to_string),
                                        };
                                        self.known_guilds.write().await.insert(info.id.clone(), info);
                                        tracing::info!("Tracking guild {name} ({id})");
                                    }
                                }
                                "GUILD_DELETE" => {
                                    if let Some(id) = d["id"].as_str() {
                                        self.known_guilds.write().await.remove(id);
                                        tracing::info!("Removed guild {id}");
                                    }
                                }
                                "INTERACTION_CREATE" => {
                                    let cmd = d["data"]["name"].as_str().unwrap_or("");
                                    if cmd == "ledger-status" {
                                        let (id, token) = (
                                            d["id"].as_str().unwrap_or(""),
                                            d["token"].as_str().unwrap_or(""),
                                        );
                                        let (guild_count, member_count) = stats_fn();
                                        let content = format!(
                                            "**SilenceCord Ledger Bot — Online**\n\
                                            • Address: `{ledger_addr}`\n\
                                            • Servers indexed: **{guild_count}**\n\
                                            • Discoverable SilenceCord users: **{member_count}**\n\
                                            \nConnect via `silencecord-client --ledger-addr {ledger_addr}` (or paste the address into Settings → Ledger Bot Address)."
                                        );
                                        let _ = self.respond_interaction(id, token, &content).await;
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    async fn respond_interaction(&self, id: &str, token: &str, content: &str) -> BotResult<()> {
        let body = json!({
            "type": 4,
            "data": {
                "content": content,
                "flags": 64
            }
        });
        let _ = self
            .http
            .post(format!("{DISCORD_API_BASE}/interactions/{id}/{token}/callback"))
            .json(&body)
            .send()
            .await?;
        Ok(())
    }
}
