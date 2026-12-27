use std::path::Path;
use std::sync::{Arc, Mutex};

use arti_client::{config::TorClientConfigBuilder, BootstrapBehavior, DataStream, TorClient};
use async_trait::async_trait;
use futures::StreamExt;
use safelog::DisplayRedacted;
use silence_protocol::WirePacket;
use tokio::sync::{mpsc, oneshot, RwLock};
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname, RunningOnionService};
use tor_rtcompat::PreferredRuntime;

use crate::{
    read_framed_packet, write_framed_packet, ConnectionLog, NetError, NetStatus, Result, Transport,
};

type IncomingItem = (WirePacket, Option<oneshot::Sender<WirePacket>>);

pub const ONION_PORT: u16 = 9443;

/// Embedded pure-Rust Tor transport (`arti-client` + `tor-hsservice`).
/// Every user automatically gets a persistent v3 `.onion` service with zero external
/// Tor daemon and zero IP exposure to peers OR public blind relays.
pub struct ArtiTorTransport {
    client: Arc<TorClient<PreferredRuntime>>,
    _onion_service: Arc<RunningOnionService>,
    onion_addr: String,
    status: Arc<RwLock<NetStatus>>,
    conn_log: ConnectionLog,
    blobs_dir: Arc<std::sync::RwLock<Option<std::path::PathBuf>>>,
    incoming_rx: Mutex<Option<mpsc::UnboundedReceiver<IncomingItem>>>,
}

impl ArtiTorTransport {
    pub async fn start(
        data_dir: &Path,
        nickname_str: &str,
        live_status: Arc<RwLock<NetStatus>>,
        conn_log: ConnectionLog,
    ) -> Result<Self> {
        let state_dir = data_dir.join("tor_state");
        let cache_dir = data_dir.join("tor_cache");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::create_dir_all(&cache_dir)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [data_dir, state_dir.as_path(), cache_dir.as_path()] {
                if let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)) {
                    conn_log.warn(
                        "Tor",
                        format!("Could not set 0700 permissions on {}: {e}", dir.display()),
                    );
                }
            }
            conn_log.info("Tor", "Enforced 0700 permissions on Tor data directories");
        }

        crate::init_tls_provider();
        conn_log.info("Tor", "Installed rustls aws-lc-rs CryptoProvider");

        let init_msg = "0% — Initializing Arti".to_string();
        *live_status.write().await = NetStatus::BootstrappingTor(init_msg.clone());
        conn_log.set_progress(Some(0));
        conn_log.info("Tor", format!("State dir: {}", state_dir.display()));
        conn_log.info("Tor", format!("Cache dir: {}", cache_dir.display()));

        let config = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir)
            .build()
            .map_err(|e| {
                let msg = format!("config build: {e}");
                conn_log.error("Tor", &msg);
                NetError::Tor(msg)
            })?;

        let runtime = PreferredRuntime::current().map_err(|e| {
            let msg = format!("Tor runtime init failed: {e}");
            conn_log.error("Tor", &msg);
            NetError::Tor(msg)
        })?;

        let client = TorClient::with_runtime(runtime)
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped()
            .map_err(|e| {
                let msg = format!("create_unbootstrapped failed: {e}");
                conn_log.error("Tor", &msg);
                NetError::Tor(msg)
            })?;

        conn_log.info(
            "Tor",
            "Arti unbootstrapped client created; starting Tor bootstrap…",
        );

        // Monitor live bootstrap progress, status changes, and blockages in the background.
        let mut events = client.bootstrap_events();
        let status_bg = Arc::clone(&live_status);
        let log_bg = conn_log.clone();
        let monitor_handle = tokio::spawn(async move {
            let mut last_summary = String::new();
            while let Some(st) = events.next().await {
                let pct = (st.as_frac().clamp(0.0, 1.0) * 100.0).round() as u8;
                log_bg.set_progress(Some(pct));

                let (is_blocked, summary) = if let Some(blockage) = st.blocked() {
                    if matches!(blockage.kind(), arti_client::status::BlockageKind::Disabled) {
                        continue;
                    }
                    (
                        true,
                        format!(
                            "{pct}% — Blocked ({:?}): {}",
                            blockage.kind(),
                            blockage.message()
                        ),
                    )
                } else {
                    (false, format!("{pct}% — {st}"))
                };

                if summary != last_summary {
                    last_summary = summary.clone();
                    if is_blocked {
                        log_bg.warn("Tor", &summary);
                    } else {
                        log_bg.info("Tor", &summary);
                    }
                    *status_bg.write().await = NetStatus::BootstrappingTor(summary);
                }

                if st.ready_for_traffic() {
                    break;
                }
            }
        });

        if let Err(e) = client.bootstrap().await {
            monitor_handle.abort();
            let msg = format!("bootstrap failed: {e:#}");
            conn_log.error("Tor", &msg);
            *live_status.write().await = NetStatus::Error(msg.clone());
            return Err(NetError::Tor(msg));
        }

        let _ = monitor_handle.await;
        conn_log.set_progress(Some(100));
        conn_log.success("Tor", "Tor circuits bootstrapped (100%)");

        let pub_msg = "Publishing v3 Onion Service".to_string();
        *live_status.write().await = NetStatus::BootstrappingTor(pub_msg.clone());
        conn_log.info("Tor", pub_msg);

        let nickname: HsNickname = nickname_str.parse().map_err(|e| {
            let msg = format!("invalid hs nickname: {e}");
            conn_log.error("Tor", &msg);
            NetError::Tor(msg)
        })?;
        let hs_config = OnionServiceConfigBuilder::default()
            .nickname(nickname)
            .build()
            .map_err(|e| {
                let msg = format!("onion config: {e}");
                conn_log.error("Tor", &msg);
                NetError::Tor(msg)
            })?;

        let (onion_service, rend_requests) = client
            .launch_onion_service(hs_config)
            .map_err(|e| {
                let msg = format!("launch onion service: {e}");
                conn_log.error("Tor", &msg);
                NetError::Tor(msg)
            })?
            .ok_or_else(|| {
                let msg = "onion service disabled in config".to_string();
                conn_log.error("Tor", &msg);
                NetError::Tor(msg)
            })?;

        let hs_id = onion_service.onion_address().ok_or_else(|| {
            let msg = "onion address unavailable".to_string();
            conn_log.error("Tor", &msg);
            NetError::Tor(msg)
        })?;
        let onion_addr = format!("{}:{ONION_PORT}", hs_id.display_unredacted());
        conn_log.success("Onion", format!("Assigned v3 address: {onion_addr}"));

        // Monitor ongoing onion service reachability transitions.
        let mut hs_events = onion_service.status_events();
        let log_hs = conn_log.clone();
        tokio::spawn(async move {
            use tor_hsservice::status::Problem;
            let mut last_line = String::new();
            while let Some(st) = hs_events.next().await {
                let state = st.state();
                let reachable = state.is_fully_reachable();
                let problem = st.current_problem();
                let line = match problem {
                    Some(Problem::Ipt(errs)) if errs.is_empty() => {
                        format!("state={state:?} reachable={reachable} (establishing intro points)")
                    }
                    Some(Problem::Ipt(errs)) => {
                        format!(
                            "state={state:?} reachable={reachable} (intro point warning: {} error(s))",
                            errs.len()
                        )
                    }
                    Some(Problem::DescriptorUpload(errs)) => {
                        format!(
                            "state={state:?} reachable={reachable} (descriptor upload warning: {} HSDir retry/timeout(s))",
                            errs.len()
                        )
                    }
                    Some(Problem::Runtime(e)) => {
                        format!("state={state:?} reachable={reachable} (runtime error: {e})")
                    }
                    Some(_) => {
                        format!("state={state:?} reachable={reachable} (transient warning)")
                    }
                    None => format!("state={state:?} reachable={reachable}"),
                };
                if line != last_line {
                    last_line = line.clone();
                    if problem.is_some() {
                        log_hs.warn("Onion", line);
                    } else if reachable {
                        log_hs.success("Onion", line);
                    } else {
                        log_hs.info("Onion", line);
                    }
                }
            }
        });

        let shielded = NetStatus::TorShielded(onion_addr.clone());
        *live_status.write().await = shielded;

        let (tx, rx) = mpsc::unbounded_channel::<IncomingItem>();
        let blobs_dir: Arc<std::sync::RwLock<Option<std::path::PathBuf>>> =
            Arc::new(std::sync::RwLock::new(None));
        let blobs_in = Arc::clone(&blobs_dir);
        let log_in = conn_log.clone();
        tokio::spawn(async move {
            let mut stream_reqs = handle_rend_requests(rend_requests);
            while let Some(stream_req) = stream_reqs.next().await {
                let tx_c = tx.clone();
                let blobs_c = Arc::clone(&blobs_in);
                let log_req = log_in.clone();
                tokio::spawn(async move {
                    match stream_req.accept(Connected::new_empty()).await {
                        Ok(mut data_stream) => {
                            log_req.info("Onion", "Accepted incoming peer stream");
                            if let Ok(pkt) = read_framed_packet(&mut data_stream).await {
                                if let WirePacket::MediaStreamReq { media_id, offset } = pkt {
                                    let dir = blobs_c.read().ok().and_then(|g| g.clone());
                                    if let Err(e) = crate::serve_media_stream(
                                        &mut data_stream,
                                        dir,
                                        media_id,
                                        offset,
                                    )
                                    .await
                                    {
                                        log_req.warn(
                                            "Media",
                                            format!("Media stream serve error: {e}"),
                                        );
                                    }
                                    return;
                                }
                                let wants_reply = matches!(
                                    pkt,
                                    WirePacket::DagSyncReq { .. }
                                        | WirePacket::MediaChunkReq { .. }
                                        | WirePacket::Ping
                                        | WirePacket::PresencePing { .. }
                                );
                                if wants_reply {
                                    let (reply_tx, reply_rx) = oneshot::channel();
                                    let _ = tx_c.send((pkt, Some(reply_tx)));
                                    if let Ok(Ok(r)) = tokio::time::timeout(
                                        std::time::Duration::from_secs(20),
                                        reply_rx,
                                    )
                                    .await
                                    {
                                        let _ = write_framed_packet(&mut data_stream, &r).await;
                                    }
                                } else {
                                    let _ = tx_c.send((pkt, None));
                                }
                            }
                        }
                        Err(e) => {
                            log_req.warn("Onion", format!("Incoming stream accept failed: {e}"));
                        }
                    }
                });
            }
        });

        Ok(Self {
            client,
            _onion_service: onion_service,
            onion_addr,
            status: live_status,
            conn_log,
            blobs_dir,
            incoming_rx: Mutex::new(Some(rx)),
        })
    }

    /// Opens an anonymous stream through Tor (used both for peer `.onion` connections
    /// AND for reaching public blind Nostr relays without exposing the user's real IP).
    pub async fn connect_stream(&self, target: &str) -> Result<DataStream> {
        self.conn_log
            .info("Tor", format!("Opening circuit to {target}"));
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true));
        self.client
            .connect_with_prefs(target, &prefs)
            .await
            .map_err(|e| {
                let msg = format!("connect {target}: {e}");
                self.conn_log.warn("Tor", &msg);
                NetError::Tor(msg)
            })
    }

    pub fn clone_client(&self) -> Arc<TorClient<PreferredRuntime>> {
        self.client.clone()
    }

    pub fn is_onion_reachable(&self) -> bool {
        self._onion_service.status().state().is_fully_reachable()
    }

    pub async fn wait_until_reachable(&self, timeout: std::time::Duration) -> Result<()> {
        if self.is_onion_reachable() {
            return Ok(());
        }
        let mut events = self._onion_service.status_events();
        let fut = async {
            while let Some(st) = events.next().await {
                if st.state().is_fully_reachable() {
                    return Ok(());
                }
            }
            Err(NetError::Tor(
                "onion service status stream ended before becoming reachable".into(),
            ))
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| NetError::Tor(format!("onion service not reachable within {timeout:?}")))?
    }
}

/// Copies cached Tor directory consensus/microdescriptor files (excluding lockfiles) into a fresh
/// peer's `tor_cache` directory without ever touching `tor_state`. Speeds up multi-account Tor
/// test swarms by avoiding redownloading ~10k microdescriptors per dummy peer.
pub fn seed_tor_cache(from_cache_dir: &Path, to_cache_dir: &Path) -> std::io::Result<()> {
    if !from_cache_dir.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(to_cache_dir)?;
    copy_dir_skip_locks(from_cache_dir, to_cache_dir)
}

fn copy_dir_skip_locks(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".lock")
            || name_str.ends_with("-wal")
            || name_str.ends_with("-shm")
            || name_str.ends_with("-journal")
        {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_dir_skip_locks(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            let _ = std::fs::copy(&src_path, &dst_path);
        }
    }
    Ok(())
}

#[async_trait]
impl Transport for ArtiTorTransport {
    fn my_address(&self) -> String {
        self.onion_addr.clone()
    }

    fn status(&self) -> NetStatus {
        self.status
            .try_read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| NetStatus::TorShielded(self.onion_addr.clone()))
    }

    async fn send_packet(&self, target_addr: &str, packet: &WirePacket) -> Result<()> {
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            self.connect_stream(target_addr),
        )
        .await
        .map_err(|_| {
            let msg = format!("Tor connect timeout: {target_addr}");
            self.conn_log.warn("Tor", &msg);
            NetError::Tor(msg)
        })??;
        write_framed_packet(&mut stream, packet).await
    }

    async fn request_packet(
        &self,
        target_addr: &str,
        packet: &WirePacket,
    ) -> Result<Option<WirePacket>> {
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            self.connect_stream(target_addr),
        )
        .await
        .map_err(|_| {
            let msg = format!("Tor connect timeout: {target_addr}");
            self.conn_log.warn("Tor", &msg);
            NetError::Tor(msg)
        })??;
        write_framed_packet(&mut stream, packet).await?;
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(45),
            read_framed_packet(&mut stream),
        )
        .await
        .map_err(|_| {
            let msg = format!("Tor response timeout: {target_addr}");
            self.conn_log.warn("Tor", &msg);
            NetError::Tor(msg)
        })??;
        Ok(Some(resp))
    }

    fn take_incoming(&self) -> Option<mpsc::UnboundedReceiver<IncomingItem>> {
        self.incoming_rx.lock().ok()?.take()
    }

    fn tor_client(&self) -> Option<Arc<TorClient<PreferredRuntime>>> {
        Some(self.clone_client())
    }

    fn set_media_blobs_dir(&self, dir: std::path::PathBuf) {
        if let Ok(mut guard) = self.blobs_dir.write() {
            *guard = Some(dir);
        }
    }

    async fn stream_media_to_file(
        &self,
        target_addr: &str,
        media_id: [u8; 32],
        offset: u64,
        dest_path: &std::path::Path,
        progress: Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<u64> {
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            self.connect_stream(target_addr),
        )
        .await
        .map_err(|_| {
            let msg = format!("Tor media connect timeout: {target_addr}");
            self.conn_log.warn("Tor", &msg);
            NetError::Tor(msg)
        })??;
        let req = WirePacket::MediaStreamReq { media_id, offset };
        write_framed_packet(&mut stream, &req).await?;
        crate::receive_media_stream(&mut stream, dest_path, offset, progress).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn arti_unbootstrapped_client_initializes_without_panicking() {
        crate::init_tls_provider();
        let root = std::env::temp_dir().join(format!(
            "silencecord-arti-init-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state_dir = root.join("tor_state");
        let cache_dir = root.join("tor_cache");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [root.as_path(), state_dir.as_path(), cache_dir.as_path()] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }

        let cfg = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir)
            .build()
            .expect("config build");
        let runtime = PreferredRuntime::current().expect("PreferredRuntime::current");
        let client = TorClient::with_runtime(runtime)
            .config(cfg)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped();
        let _ = std::fs::remove_dir_all(&root);
        client.expect("create_unbootstrapped should succeed without panicking");
    }
}
