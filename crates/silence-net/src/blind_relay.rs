use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arti_client::TorClient;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures::{future::join_all, SinkExt, StreamExt};
use k256::schnorr::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use silence_protocol::DiscoveryCard;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tor_rtcompat::PreferredRuntime;

use crate::{ConnectionLog, NetError, Result};

/// Nostr NIP-01 custom application event kinds (ephemeral/parameterized replaceable ranges).
pub const KIND_DISCOVERY_CARD: u16 = 30789;
pub const KIND_BLIND_MAILBOX: u16 = 29789; // Wait: use regular storable range so offline users fetch later
pub const KIND_STORED_MAILBOX: u16 = 4789;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl NostrEvent {
    /// Builds and signs a NIP-01 event using a **fresh random throwaway BIP-340 Schnorr keypair**
    /// so blind relays cannot correlate multiple envelopes sent by the same user.
    pub fn create_ephemeral_signed(
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        created_at: u64,
    ) -> Result<Self> {
        let mut sk_bytes = [0u8; 32];
        getrandom::fill(&mut sk_bytes).map_err(|e| NetError::Relay(e.to_string()))?;
        let signing_key = SigningKey::from_bytes(&sk_bytes.into())
            .map_err(|e| NetError::Relay(format!("schnorr key: {e}")))?;
        let pubkey = hex::encode(signing_key.verifying_key().to_bytes());

        let serialized = serde_json::json!([0, pubkey, created_at, kind, tags, content]);
        let mut hasher = Sha256::new();
        hasher.update(serialized.to_string().as_bytes());
        let id_bytes: [u8; 32] = hasher.finalize().into();
        let id = hex::encode(id_bytes);

        let mut aux = [0u8; 32];
        getrandom::fill(&mut aux).map_err(|e| NetError::Relay(e.to_string()))?;
        let sig = signing_key
            .sign_raw(&id_bytes, &aux)
            .map_err(|e| NetError::Relay(format!("schnorr sign: {e}")))?;

        Ok(Self {
            id,
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: hex::encode(sig.to_bytes()),
        })
    }

    pub fn verify(&self) -> Result<()> {
        let serialized = serde_json::json!([
            0,
            self.pubkey,
            self.created_at,
            self.kind,
            self.tags,
            self.content
        ]);
        let mut hasher = Sha256::new();
        hasher.update(serialized.to_string().as_bytes());
        let id_bytes: [u8; 32] = hasher.finalize().into();
        if hex::encode(id_bytes) != self.id {
            return Err(NetError::Relay("nostr event id mismatch".into()));
        }

        let pk_raw = hex::decode(&self.pubkey).map_err(|_| NetError::Relay("bad pubkey hex".into()))?;
        let pk_arr: [u8; 32] = pk_raw
            .try_into()
            .map_err(|_| NetError::Relay("bad pubkey len".into()))?;
        let vk = VerifyingKey::from_bytes(&pk_arr.into())
            .map_err(|_| NetError::Relay("invalid schnorr pubkey".into()))?;

        let sig_raw = hex::decode(&self.sig).map_err(|_| NetError::Relay("bad sig hex".into()))?;
        let sig = k256::schnorr::Signature::try_from(sig_raw.as_slice())
            .map_err(|_| NetError::Relay("invalid schnorr sig".into()))?;
        vk.verify_raw(&id_bytes, &sig)
            .map_err(|_| NetError::Relay("schnorr signature verification failed".into()))
    }
}

const RELAY_FAILURE_THRESHOLD: u32 = 3;
const RELAY_COOLDOWN_MS: u64 = 5 * 60 * 1000;

#[derive(Clone, Debug, Default)]
struct RelayHealth {
    consecutive_failures: u32,
    cooldown_until_ms: u64,
    was_unhealthy: bool,
}

impl RelayHealth {
    fn is_in_cooldown(&self, now_ms: u64) -> bool {
        now_ms < self.cooldown_until_ms
    }

    /// Records a relay failure and returns `(should_warn, entered_cooldown)`.
    fn record_failure(&mut self, now_ms: u64) -> (bool, bool) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= RELAY_FAILURE_THRESHOLD {
            self.cooldown_until_ms = now_ms + RELAY_COOLDOWN_MS;
            self.was_unhealthy = true;
            self.consecutive_failures = 0;
            (true, true)
        } else {
            (self.consecutive_failures == 1, false)
        }
    }

    /// Records a relay success and returns `true` if the relay just recovered from degraded state.
    fn record_success(&mut self) -> bool {
        let recovered = self.was_unhealthy;
        self.consecutive_failures = 0;
        self.cooldown_until_ms = 0;
        self.was_unhealthy = false;
        recovered
    }
}

/// Zero-hardware blind offline mailbox & discovery client using public Nostr relays.
/// When embedded Tor is active, every WebSocket TLS connection is tunneled through Tor
/// so NO relay ever observes the user's real IP address.
#[derive(Clone)]
pub struct BlindRelayClient {
    relays: Vec<String>,
    tor_client: Option<Arc<TorClient<PreferredRuntime>>>,
    tls_connector: TlsConnector,
    conn_log: ConnectionLog,
    health: Arc<Mutex<HashMap<String, RelayHealth>>>,
}

impl BlindRelayClient {
    pub fn new(relays: Vec<String>, tor_client: Option<Arc<TorClient<PreferredRuntime>>>) -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("default TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        Self {
            relays,
            tor_client,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            conn_log: ConnectionLog::new(),
            health: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_log(mut self, conn_log: ConnectionLog) -> Self {
        self.conn_log = conn_log;
        self
    }

    fn active_relays(&self, now_ms: u64) -> Vec<String> {
        let candidates: Vec<String> = self.relays.iter().take(3).cloned().collect();
        let guard = match self.health.lock() {
            Ok(g) => g,
            Err(_) => return candidates,
        };
        candidates
            .into_iter()
            .filter(|r| !guard.get(r).is_some_and(|h| h.is_in_cooldown(now_ms)))
            .collect()
    }

    fn record_relay_success(&self, relay: &str) {
        let recovered = self
            .health
            .lock()
            .ok()
            .is_some_and(|mut g| g.entry(relay.to_string()).or_default().record_success());
        if recovered {
            self.conn_log.success("Relay", format!("{relay} recovered"));
        }
    }

    fn record_relay_failure(&self, relay: &str, err: &str, context: &str) {
        let now_ms = silence_protocol::current_timestamp_ms();
        let (should_warn, entered_cooldown) = self
            .health
            .lock()
            .ok()
            .map(|mut g| g.entry(relay.to_string()).or_default().record_failure(now_ms))
            .unwrap_or((true, false));
        if entered_cooldown {
            self.conn_log.warn(
                "Relay",
                format!("{relay} entered 5m cooldown after {RELAY_FAILURE_THRESHOLD} failures ({err})"),
            );
        } else if should_warn {
            self.conn_log
                .warn("Relay", format!("{context} ({relay}): {err}"));
        }
    }

    pub fn set_relays(&mut self, relays: Vec<String>) {
        self.relays = relays;
    }

    pub fn relays(&self) -> &[String] {
        &self.relays
    }

    /// Publishes a signed `DiscoveryCard` keyed by an opaque BLAKE3 hash of the Discord handle.
    pub async fn publish_discovery_card(&self, handle: &str, card: &DiscoveryCard) -> Result<usize> {
        let lookup_key = hex::encode(DiscoveryCard::handle_lookup_key(handle));
        let packed = silence_protocol::pack_payload(card)?;
        let content = STANDARD.encode(packed);
        let now_s = silence_protocol::current_timestamp_ms() / 1000;
        let event = NostrEvent::create_ephemeral_signed(
            KIND_DISCOVERY_CARD,
            vec![vec!["d".into(), lookup_key]],
            content,
            now_s,
        )?;
        self.publish_event(&event).await
    }

    /// Looks up a peer's signed `DiscoveryCard` by Discord handle over blind relays.
    /// Verifies the Ed25519 self-signature and returns the freshest valid card.
    pub async fn lookup_discovery_card(&self, handle: &str) -> Result<Option<DiscoveryCard>> {
        let lookup_key = hex::encode(DiscoveryCard::handle_lookup_key(handle));
        let filter = serde_json::json!({
            "kinds": [KIND_DISCOVERY_CARD],
            "#d": [lookup_key],
            "limit": 5
        });
        let events = self.query_events(&filter).await;
        let mut best: Option<DiscoveryCard> = None;
        for ev in events {
            if ev.verify().is_err() {
                continue;
            }
            let Ok(raw) = STANDARD.decode(&ev.content) else {
                continue;
            };
            let Ok(card) = silence_protocol::unpack_payload::<DiscoveryCard>(&raw) else {
                continue;
            };
            if card.verify().is_err() {
                continue;
            }
            if best
                .as_ref()
                .map(|b| card.created_at_ms > b.created_at_ms)
                .unwrap_or(true)
            {
                best = Some(card);
            }
        }
        Ok(best)
    }

    /// Drops an opaque, padded, sealed-sender ciphertext envelope into a rotating/derived
    /// blind mailbox on up to 3 independent public relays.
    pub async fn push_sealed_envelope(&self, mailbox_id: &[u8; 32], sealed_bytes: &[u8]) -> Result<usize> {
        let mb_hex = hex::encode(mailbox_id);
        let content = STANDARD.encode(sealed_bytes);
        let now_s = silence_protocol::current_timestamp_ms() / 1000;
        let event = NostrEvent::create_ephemeral_signed(
            KIND_STORED_MAILBOX,
            vec![vec!["m".into(), mb_hex]],
            content,
            now_s,
        )?;
        self.publish_event(&event).await
    }

    /// Polls a derived blind mailbox for offline envelopes stored since `since_s`.
    pub async fn fetch_mailbox(&self, mailbox_id: &[u8; 32], since_s: u64) -> Vec<(String, Vec<u8>)> {
        let mb_hex = hex::encode(mailbox_id);
        let mut filter = serde_json::json!({
            "kinds": [KIND_STORED_MAILBOX],
            "#m": [mb_hex],
            "limit": 50
        });
        if since_s > 0 {
            filter["since"] = serde_json::json!(since_s);
        }
        let events = self.query_events(&filter).await;
        let mut out = Vec::new();
        for ev in events {
            if ev.verify().is_err() {
                continue;
            }
            if let Ok(bytes) = STANDARD.decode(&ev.content) {
                out.push((ev.id, bytes));
            }
        }
        out
    }

    async fn connect_ws(
        &self,
        relay_url: &str,
    ) -> Result<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>>
    {
        let parsed = url::Url::parse(relay_url).map_err(|e| NetError::Relay(e.to_string()))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| NetError::Relay("missing relay host".into()))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);

        let tcp = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            tokio::net::TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| NetError::Relay(format!("tcp timeout: {relay_url}")))??;

        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| NetError::Relay(e.to_string()))?;
        let tls = self
            .tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| NetError::Relay(format!("tls failed: {e}")))?;

        let (ws, _) = tokio_tungstenite::client_async(relay_url, tls)
            .await
            .map_err(|e| NetError::Relay(format!("ws handshake: {e}")))?;
        Ok(ws)
    }

    async fn connect_ws_over_tor(
        &self,
        tor: &TorClient<PreferredRuntime>,
        relay_url: &str,
    ) -> Result<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<arti_client::DataStream>>>
    {
        let parsed = url::Url::parse(relay_url).map_err(|e| NetError::Relay(e.to_string()))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| NetError::Relay("missing relay host".into()))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addr = format!("{host}:{port}");

        let stream = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tor.connect(addr),
        )
        .await
        .map_err(|_| NetError::Relay(format!("tor relay timeout: {relay_url}")))?
        .map_err(|e| NetError::Relay(format!("tor connect {relay_url}: {e}")))?;

        let server_name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|e| NetError::Relay(e.to_string()))?;
        let tls = self
            .tls_connector
            .connect(server_name, stream)
            .await
            .map_err(|e| NetError::Relay(format!("tls over tor failed: {e}")))?;

        let (ws, _) = tokio_tungstenite::client_async(relay_url, tls)
            .await
            .map_err(|e| NetError::Relay(format!("ws over tor handshake: {e}")))?;
        Ok(ws)
    }

    async fn publish_event(&self, event: &NostrEvent) -> Result<usize> {
        let msg = serde_json::json!(["EVENT", event]).to_string();
        let now_ms = silence_protocol::current_timestamp_ms();
        let mut targets = self.active_relays(now_ms);
        if targets.is_empty() {
            // For publishes, try all configured relays even if cooled down.
            targets = self.relays.iter().take(3).cloned().collect();
        }

        let futs = targets.into_iter().map(|relay| {
            let msg_c = msg.clone();
            async move {
                let res = if let Some(tor) = &self.tor_client {
                    match self.connect_ws_over_tor(tor, &relay).await {
                        Ok(mut ws) => {
                            let send_ok = ws.send(Message::Text(msg_c.into())).await.is_ok();
                            let _ = ws.close(None).await;
                            if send_ok {
                                Ok(true)
                            } else {
                                Err("send failed over Tor".to_string())
                            }
                        }
                        Err(e) => Err(e.to_string()),
                    }
                } else {
                    match self.connect_ws(&relay).await {
                        Ok(mut ws) => {
                            let send_ok = ws.send(Message::Text(msg_c.into())).await.is_ok();
                            let _ = ws.close(None).await;
                            if send_ok {
                                Ok(false)
                            } else {
                                Err("send failed".to_string())
                            }
                        }
                        Err(e) => Err(e.to_string()),
                    }
                };
                match res {
                    Ok(via_tor) => {
                        self.record_relay_success(&relay);
                        let suffix = if via_tor { " via Tor" } else { "" };
                        self.conn_log
                            .success("Relay", format!("Published event{suffix} to {relay}"));
                        true
                    }
                    Err(e) => {
                        self.record_relay_failure(&relay, &e, "Connect failed");
                        false
                    }
                }
            }
        });

        let outcomes = join_all(futs).await;
        Ok(outcomes.into_iter().filter(|&ok| ok).count())
    }

    async fn query_events(&self, filter: &serde_json::Value) -> Vec<NostrEvent> {
        let sub_id = "scq";
        let req_msg = serde_json::json!(["REQ", sub_id, filter]).to_string();
        let now_ms = silence_protocol::current_timestamp_ms();
        let targets = self.active_relays(now_ms);

        let futs_typed = targets.into_iter().map(|relay| {
            let req_c = req_msg.clone();
            async move {
                if let Some(tor) = &self.tor_client {
                    match self.connect_ws_over_tor(tor, &relay).await {
                        Ok(ws) => {
                            let evs = read_sub_events(ws, &req_c).await;
                            self.record_relay_success(&relay);
                            if !evs.is_empty() {
                                self.conn_log.info(
                                    "Relay",
                                    format!("Polled {relay} via Tor ({} event(s))", evs.len()),
                                );
                            }
                            evs
                        }
                        Err(e) => {
                            self.record_relay_failure(&relay, &e.to_string(), "Poll failed");
                            Vec::new()
                        }
                    }
                } else {
                    match self.connect_ws(&relay).await {
                        Ok(ws) => {
                            let evs = read_sub_events(ws, &req_c).await;
                            self.record_relay_success(&relay);
                            if !evs.is_empty() {
                                self.conn_log.info(
                                    "Relay",
                                    format!("Polled {relay} ({} event(s))", evs.len()),
                                );
                            }
                            evs
                        }
                        Err(e) => {
                            self.record_relay_failure(&relay, &e.to_string(), "Poll failed");
                            Vec::new()
                        }
                    }
                }
            }
        });

        join_all(futs_typed).await.into_iter().flatten().collect()
    }
}

async fn read_sub_events<S>(
    mut ws: tokio_tungstenite::WebSocketStream<S>,
    req_msg: &str,
) -> Vec<NostrEvent>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut events = Vec::new();
    if ws.send(Message::Text(req_msg.to_string().into())).await.is_err() {
        return events;
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_secs(3), ws.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                    if let Some(arr) = val.as_array() {
                        match arr.first().and_then(|v| v.as_str()) {
                            Some("EVENT") => {
                                if let Some(ev_val) = arr.get(2) {
                                    if let Ok(ev) =
                                        serde_json::from_value::<NostrEvent>(ev_val.clone())
                                    {
                                        events.push(ev);
                                    }
                                }
                            }
                            Some("EOSE") => break,
                            _ => {}
                        }
                    }
                }
            }
            _ => break,
        }
    }
    let _ = ws.close(None).await;
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nostr_event_ephemeral_bip340_schnorr_sign_and_verify() {
        let ev = NostrEvent::create_ephemeral_signed(
            KIND_STORED_MAILBOX,
            vec![vec!["m".into(), "deadbeef".into()]],
            "SGVsbG8=".into(),
            1_700_000_000,
        )
        .unwrap();
        ev.verify().unwrap();

        let mut tampered = ev.clone();
        tampered.content = "Evil==".into();
        assert!(tampered.verify().is_err());

        let ev2 = NostrEvent::create_ephemeral_signed(
            KIND_STORED_MAILBOX,
            vec![vec!["m".into(), "deadbeef".into()]],
            "SGVsbG8=".into(),
            1_700_000_000,
        )
        .unwrap();
        // Throwaway keys ensure unlinkability across envelopes
        assert_ne!(ev.pubkey, ev2.pubkey);
    }

    #[test]
    fn relay_health_circuit_breaker_cooldown_and_recovery() {
        let mut h = RelayHealth::default();
        let t0 = 1_000_000u64;
        assert!(!h.is_in_cooldown(t0));

        // 1st failure warns, no cooldown
        assert_eq!(h.record_failure(t0), (true, false));
        assert!(!h.is_in_cooldown(t0));

        // 2nd failure stays quiet, no cooldown
        assert_eq!(h.record_failure(t0 + 1000), (false, false));
        assert!(!h.is_in_cooldown(t0 + 1000));

        // 3rd failure triggers 5-minute cooldown
        assert_eq!(h.record_failure(t0 + 2000), (true, true));
        assert!(h.is_in_cooldown(t0 + 3000));
        assert!(!h.is_in_cooldown(t0 + 2000 + RELAY_COOLDOWN_MS));

        // Success resets state and signals recovery
        assert!(h.record_success());
        assert!(!h.is_in_cooldown(t0 + 3000));
        assert!(!h.record_success());
    }
}
