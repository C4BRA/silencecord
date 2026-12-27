pub mod blind_relay;
pub mod discord_oauth;
pub mod ledger_client;
pub mod local_transport;
pub mod logs;
pub mod node;
pub mod tor;
pub mod updater;

pub use blind_relay::BlindRelayClient;
pub use discord_oauth::{
    build_auth_session, run_oauth_flow, run_oauth_flow_with_guilds, OAuthLoginResult,
    OAuthSession, DEFAULT_DISCORD_CLIENT_ID, DEFAULT_LEDGER_ADDR, DEFAULT_OAUTH_PORT,
    DEFAULT_OFFICIAL_SERVER_INVITE,
};
pub use ledger_client::LedgerClient;
pub use local_transport::LocalTcpTransport;
pub use logs::{ConnectionLog, LogEntry, LogLevel};
pub use node::{NodeEvent, PeerPresenceInfo, SilenceNode};
pub use tor::ArtiTorTransport;

/// Idempotently installs the `aws-lc-rs` rustls `CryptoProvider` as the process default.
/// `tor-rtcompat` (with `rustls`) requires this before constructing a `TorClient`.
pub fn init_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

use async_trait::async_trait;
use silence_protocol::WirePacket;
use thiserror::Error;
use tokio::sync::mpsc;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("transport error: {0}")]
    Transport(String),
    #[error("OAuth2 error: {0}")]
    OAuth(String),
    #[error("Tor error: {0}")]
    Tor(String),
    #[error("blind relay error: {0}")]
    Relay(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] silence_crypto::CryptoError),
    #[error("protocol error: {0}")]
    Protocol(#[from] silence_protocol::ProtocolError),
    #[error("storage error: {0}")]
    Storage(#[from] silence_storage::StorageError),
    #[error("media error: {0}")]
    Media(#[from] silence_media::MediaError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid state: {0}")]
    InvalidState(String),
    #[error("not found: {0}")]
    NotFound(String),
}

pub type Result<T> = std::result::Result<T, NetError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetStatus {
    Offline,
    BootstrappingTor(String),
    TorShielded(String),
    LocalDev(String),
    Error(String),
}

impl NetStatus {
    pub fn label(&self) -> String {
        match self {
            NetStatus::Offline => "Offline".into(),
            NetStatus::BootstrappingTor(msg) => format!("Connecting to Tor… ({msg})"),
            NetStatus::TorShielded(_) => "Tor Shielded".into(),
            NetStatus::LocalDev(addr) => format!("Local Dev ({addr})"),
            NetStatus::Error(e) => format!("Network Error: {e}"),
        }
    }

    pub fn is_shielded(&self) -> bool {
        matches!(self, NetStatus::TorShielded(_))
    }
}

/// Abstract transport layer decoupling SilenceCord's crypto, protocol, and UI
/// from whether packets travel over embedded Tor v3 `.onion` streams or local TCP in tests.
#[async_trait]
pub trait Transport: Send + Sync {
    fn my_address(&self) -> String;
    fn status(&self) -> NetStatus;
    async fn send_packet(&self, target_addr: &str, packet: &WirePacket) -> Result<()>;
    async fn request_packet(&self, target_addr: &str, packet: &WirePacket) -> Result<Option<WirePacket>>;
    fn take_incoming(&self) -> Option<mpsc::UnboundedReceiver<(WirePacket, Option<tokio::sync::oneshot::Sender<WirePacket>>)>>;
    fn tor_client(&self) -> Option<std::sync::Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>> {
        None
    }
}

pub async fn write_framed_packet<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    packet: &WirePacket,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let payload = silence_protocol::pack_payload(packet)?;
    if payload.len() > 16 * 1024 * 1024 {
        return Err(NetError::Transport("packet exceeds 16 MiB limit".into()));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_framed_packet<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<WirePacket> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 16 * 1024 * 1024 {
        return Err(NetError::Transport(format!("invalid frame length: {len}")));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(silence_protocol::unpack_payload(&buf)?)
}
