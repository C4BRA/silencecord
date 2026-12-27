use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use silence_crypto::IdentityKeys;
use silence_net::{
    seed_tor_cache, ArtiTorTransport, BlindRelayClient, ConnectionLog, LocalTcpTransport,
    NetStatus, SilenceNode, Transport,
};
use silence_protocol::ChatContent;
use silence_storage::{EncryptedStore, RequestDirection, RequestStatus};
use silencecord_bot::{
    wait_until_onion_reachable, LedgerServer, LedgerServerConfig, MockGuildBackend,
};
use tokio::sync::RwLock;

use crate::dummy_discord::{DummyAccount, DummyDiscordServer};
use crate::media_fixtures;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwarmTransport {
    LocalTcp,
    EmbeddedTor,
}

pub struct DummyPeer {
    pub account: DummyAccount,
    pub node: Arc<SilenceNode>,
    pub data_dir: PathBuf,
    pub my_address: String,
    pub my_contact_uri: String,
    pub tor: Option<Arc<ArtiTorTransport>>,
    responder_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for DummyPeer {
    fn drop(&mut self) {
        if let Some(t) = self.responder_task.take() {
            t.abort();
        }
    }
}

impl DummyPeer {
    /// Starts an autonomous responder loop so humans or agents can test 1-to-1 comms,
    /// handshakes, media transfers, and MLS groups against this dummy account with zero
    /// manual clicks on the peer side.
    ///
    /// Supported DM commands:
    /// - `/ping` → replies `pong from @<username>`
    /// - `/status` → replies address, contact count & group count
    /// - `/send-image` → sends synthetic JPEG (with EXIF marker to verify stripping)
    /// - `/send-gif` → sends synthetic 3-frame animated GIF
    /// - `/send-video` → sends synthetic MP4 via ffmpeg (if installed)
    /// - `/create-group <name>` → creates an MLS group and sends a DM invite card back
    /// - anything else → replies `echo(@<username>): <body>` (ignoring other `echo(` / `pong ` replies to avoid loops)
    pub fn spawn_auto_responder(&mut self) {
        if self.responder_task.is_some() {
            return;
        }
        let node = Arc::clone(&self.node);
        let username = self.account.username.clone();
        let data_dir = self.data_dir.clone();
        let handle = tokio::spawn(async move {
            let mut seen_msgs: HashSet<[u8; 32]> = HashSet::new();
            let my_pk = node.public_identity().await.ed25519_pub;
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;

                // 1. Auto-accept pending incoming handshakes.
                if let Ok(reqs) = node.list_requests().await {
                    for req in reqs {
                        if req.direction == RequestDirection::Incoming
                            && req.status == RequestStatus::Pending
                        {
                            let _ = node.accept_handshake(&req.request_id).await;
                        }
                    }
                }

                // 2. Auto-respond to new messages in DMs and groups (deduped by msg_id).
                let Ok(groups) = node.list_groups().await else {
                    continue;
                };
                for g in groups {
                    let gid = g.metadata.group_id;
                    let is_dm = g.metadata.is_dm;
                    let Ok(msgs) = node.list_ordered_messages(&gid).await else {
                        continue;
                    };
                    for sm in msgs {
                        if !seen_msgs.insert(sm.msg.msg_id) {
                            continue;
                        }
                        if sm.msg.sender_pubkey == my_pk {
                            continue;
                        }
                        match sm.msg.content.unwrap_inner().clone() {
                            ChatContent::GroupInviteCard(prop) => {
                                let _ = node.accept_group_invite_card(&prop).await;
                            }
                            ChatContent::Text { body, .. } => {
                                let trimmed = body.trim();
                                // Loop guard so two auto-responders never ping-pong endlessly.
                                if trimmed.starts_with("echo(@")
                                    || trimmed.starts_with("pong from @")
                                    || trimmed.starts_with("status(@")
                                    || trimmed.starts_with("[auto-group]")
                                {
                                    continue;
                                }
                                if trimmed == "/ping" {
                                    let _ = node
                                        .send_text_message(
                                            &gid,
                                            &format!("pong from @{username}"),
                                            Some(sm.msg.msg_id),
                                            false,
                                        )
                                        .await;
                                } else if trimmed == "/status" {
                                    let contacts = node.list_contacts().await.unwrap_or_default().len();
                                    let gcount = node.list_groups().await.unwrap_or_default().len();
                                    let _ = node
                                        .send_text_message(
                                            &gid,
                                            &format!(
                                                "status(@{username}): addr={} contacts={contacts} groups={gcount}",
                                                node.my_address()
                                            ),
                                            Some(sm.msg.msg_id),
                                            false,
                                        )
                                        .await;
                                } else if trimmed == "/send-image" {
                                    let bytes = media_fixtures::make_jpeg_with_exif(160, 120);
                                    let path = data_dir.join("auto_reply.jpg");
                                    if std::fs::write(&path, bytes).is_ok() {
                                        let _ = node
                                            .send_file_attachment(&gid, &path, "dummy image")
                                            .await;
                                        let _ = std::fs::remove_file(&path);
                                    }
                                } else if trimmed == "/send-gif" {
                                    let bytes = media_fixtures::make_animated_gif(64, 64);
                                    let path = data_dir.join("auto_reply.gif");
                                    if std::fs::write(&path, bytes).is_ok() {
                                        let _ = node
                                            .send_file_attachment(&gid, &path, "dummy gif")
                                            .await;
                                        let _ = std::fs::remove_file(&path);
                                    }
                                } else if trimmed == "/send-video" {
                                    if let Some(bytes) = media_fixtures::make_test_mp4(1) {
                                        let path = data_dir.join("auto_reply.mp4");
                                        if std::fs::write(&path, bytes).is_ok() {
                                            let _ = node
                                                .send_file_attachment(&gid, &path, "dummy video")
                                                .await;
                                            let _ = std::fs::remove_file(&path);
                                        }
                                    } else {
                                        let _ = node
                                            .send_text_message(
                                                &gid,
                                                "echo(@ffmpeg missing): cannot synthesize MP4",
                                                Some(sm.msg.msg_id),
                                                false,
                                            )
                                            .await;
                                    }
                                } else if let Some(gname) = trimmed.strip_prefix("/create-group ") {
                                    let name = gname.trim();
                                    if !name.is_empty() {
                                        if let Ok(new_gid) = node.create_group(name, None, &[]).await {
                                            let _ = node
                                                .invite_contacts_to_group(
                                                    &new_gid,
                                                    &[sm.msg.sender_pubkey],
                                                )
                                                .await;
                                            let _ = node
                                                .send_text_message(
                                                    &gid,
                                                    &format!("[auto-group] invited you to '{name}'"),
                                                    None,
                                                    false,
                                                )
                                                .await;
                                        }
                                    }
                                } else if is_dm || trimmed.starts_with(&format!("@{username}")) {
                                    let _ = node
                                        .send_text_message(
                                            &gid,
                                            &format!("echo(@{username}): {trimmed}"),
                                            Some(sm.msg.msg_id),
                                            false,
                                        )
                                        .await;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        });
        self.responder_task = Some(handle);
    }
}

pub struct DummySwarm {
    pub root_dir: PathBuf,
    pub transport_mode: SwarmTransport,
    pub discord: Arc<DummyDiscordServer>,
    pub ledger_backend: Arc<MockGuildBackend>,
    pub ledger_server: Arc<LedgerServer>,
    pub ledger_addr: String,
    pub peers: Vec<DummyPeer>,
    _ledger_tor: Option<(
        Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>,
        Arc<tor_hsservice::RunningOnionService>,
    )>,
}

impl DummySwarm {
    pub async fn start(
        root_dir: PathBuf,
        mode: SwarmTransport,
        guild_id: &str,
        guild_name: &str,
        account_names: &[&str],
    ) -> Result<Self, String> {
        std::fs::create_dir_all(&root_dir).map_err(|e| e.to_string())?;
        let discord = Arc::new(DummyDiscordServer::start().await.map_err(|e| e.to_string())?);
        discord.add_guild(guild_id, guild_name).await;

        let mut accounts = Vec::new();
        for name in account_names {
            let acc = DummyAccount::preset(name, &[guild_id]);
            discord.add_account(acc.clone()).await;
            accounts.push(acc);
        }

        let ledger_backend = Arc::new(MockGuildBackend::new());
        discord.sync_to_mock_ledger(&ledger_backend, &[]).await;

        let bot_dir = root_dir.join("ledger_bot");
        let ledger_server = LedgerServer::new(
            LedgerServerConfig {
                data_dir: bot_dir.clone(),
                official_guild_id: Some(guild_id.to_string()),
                official_server_invite: None,
                bot_invite_url: None,
                dev_mock_guild: true,
            },
            Arc::clone(&ledger_backend) as Arc<dyn silencecord_bot::GuildBackend>,
        )
        .map_err(|e| e.to_string())?;

        let (ledger_addr, ledger_tor, seed_cache_dir) = match mode {
            SwarmTransport::LocalTcp => {
                let bound = ledger_server
                    .serve_tcp(0)
                    .await
                    .map_err(|e| e.to_string())?;
                (bound.to_string(), None, None)
            }
            SwarmTransport::EmbeddedTor => {
                let (addr, client, onion) = ledger_server
                    .serve_tor(&bot_dir)
                    .await
                    .map_err(|e| e.to_string())?;
                println!("  [swarm] ledger .onion assigned: {addr} (waiting for reachability…)");
                let reachable = wait_until_onion_reachable(&onion, Duration::from_secs(240)).await;
                if !reachable {
                    return Err(format!("Ledger onion {addr} did not become reachable within 240s"));
                }
                println!("  [swarm] ledger .onion reachable: {addr}");
                (addr, Some((client, onion)), Some(bot_dir.join("tor_cache")))
            }
        };

        let peer_futs = accounts.into_iter().map(|acc| {
            let peer_dir = root_dir.join(&acc.username);
            let l_addr = ledger_addr.clone();
            let cache_ref = seed_cache_dir.clone();
            async move {
                spawn_dummy_peer(&peer_dir, acc, mode, &l_addr, cache_ref.as_deref()).await
            }
        });
        let peers = futures::future::try_join_all(peer_futs).await?;

        Ok(Self {
            root_dir,
            transport_mode: mode,
            discord,
            ledger_backend,
            ledger_server,
            ledger_addr,
            peers,
            _ledger_tor: ledger_tor,
        })
    }

    pub fn spawn_all_auto_responders(&mut self) {
        for peer in &mut self.peers {
            peer.spawn_auto_responder();
        }
    }

    pub fn peer(&self, username: &str) -> Option<&DummyPeer> {
        self.peers
            .iter()
            .find(|p| p.account.username.eq_ignore_ascii_case(username))
    }

    pub fn peer_mut(&mut self, username: &str) -> Option<&mut DummyPeer> {
        self.peers
            .iter_mut()
            .find(|p| p.account.username.eq_ignore_ascii_case(username))
    }
}

pub async fn spawn_dummy_peer(
    data_dir: &Path,
    account: DummyAccount,
    mode: SwarmTransport,
    ledger_addr: &str,
    seed_cache_dir: Option<&Path>,
) -> Result<DummyPeer, String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let keys = IdentityKeys::generate().map_err(|e| e.to_string())?;
    let store =
        EncryptedStore::open(data_dir, *keys.storage_master_key()).map_err(|e| e.to_string())?;

    let (transport, tor_opt): (Arc<dyn Transport>, Option<Arc<ArtiTorTransport>>) = match mode {
        SwarmTransport::LocalTcp => {
            let t = LocalTcpTransport::bind(0)
                .await
                .map_err(|e| e.to_string())?;
            (Arc::new(t), None)
        }
        SwarmTransport::EmbeddedTor => {
            if let Some(src_cache) = seed_cache_dir {
                let _ = seed_tor_cache(src_cache, &data_dir.join("tor_cache"));
            }
            let live_status = Arc::new(RwLock::new(NetStatus::BootstrappingTor(
                format!("Bootstrapping dummy @{}", account.username),
            )));
            let log = ConnectionLog::new();
            let t = Arc::new(
                ArtiTorTransport::start(data_dir, "silencecord", live_status, log)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            println!(
                "  [swarm] @{} .onion assigned: {} (waiting for reachability…)",
                account.username,
                t.my_address()
            );
            t.wait_until_reachable(Duration::from_secs(240))
                .await
                .map_err(|e| format!("dummy @{} onion unreachable: {e}", account.username))?;
            println!(
                "  [swarm] @{} .onion reachable: {}",
                account.username,
                t.my_address()
            );
            (Arc::clone(&t) as Arc<dyn Transport>, Some(t))
        }
    };

    let tor_handle = tor_opt.as_ref().map(|t| t.clone_client());
    let relay = BlindRelayClient::new(vec![], tor_handle);
    let node = SilenceNode::start(keys, store, transport, relay, Some(account.profile()))
        .await
        .map_err(|e| e.to_string())?;
    node.set_ledger_addr(ledger_addr.to_string())
        .await
        .map_err(|e| e.to_string())?;
    // Authenticate through the real production LedgerRequest::Register path using the dummy OAuth token!
    node.register_with_ledger(Some(account.oauth_token.clone()))
        .await
        .map_err(|e| format!("dummy @{} ledger register failed: {e}", account.username))?;
    println!("  [swarm] @{} registered with ledger", account.username);

    let my_address = node.my_address();
    let my_contact_uri = node.my_contact_uri().await.map_err(|e| e.to_string())?;
    Ok(DummyPeer {
        account,
        node,
        data_dir: data_dir.to_path_buf(),
        my_address,
        my_contact_uri,
        tor: tor_opt,
        responder_task: None,
    })
}
