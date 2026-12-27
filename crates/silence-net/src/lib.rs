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
    build_auth_session, build_auth_session_with_endpoints, run_oauth_flow,
    run_oauth_flow_with_endpoints, run_oauth_flow_with_guilds, run_oauth_session, OAuthEndpoints,
    OAuthLoginResult, OAuthSession, DEFAULT_DISCORD_CLIENT_ID, DEFAULT_LEDGER_ADDR,
    DEFAULT_OAUTH_PORT, DEFAULT_OFFICIAL_SERVER_INVITE,
};
pub use ledger_client::LedgerClient;
pub use local_transport::LocalTcpTransport;
pub use logs::{ConnectionLog, LogEntry, LogLevel};
pub use node::{NodeEvent, PeerPresenceInfo, SilenceNode};
pub use tor::{seed_tor_cache, ArtiTorTransport};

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
    fn set_media_blobs_dir(&self, _dir: std::path::PathBuf) {}
    async fn stream_media_to_file(
        &self,
        _target_addr: &str,
        _media_id: [u8; 32],
        _offset: u64,
        _dest_path: &std::path::Path,
        _progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<u64> {
        Err(NetError::Transport("streaming unsupported".into()))
    }
}

pub const MEDIA_STREAM_CHUNK_SIZE: usize = 256 * 1024;

/// Streams raw encrypted SCMF ciphertext from `<blobs_dir>/<hex(media_id)>.scmf` starting at
/// `offset` over a single persistent stream with zero full-file RAM buffering.
pub async fn serve_media_stream<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    blobs_dir: Option<std::path::PathBuf>,
    media_id: [u8; 32],
    offset: u64,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
    let Some(dir) = blobs_dir else {
        writer.write_all(&0u64.to_be_bytes()).await?;
        writer.flush().await?;
        return Ok(());
    };
    let path = dir.join(format!("{}.scmf", hex::encode(media_id)));
    let Ok(meta) = tokio::fs::metadata(&path).await else {
        writer.write_all(&0u64.to_be_bytes()).await?;
        writer.flush().await?;
        return Ok(());
    };
    let file_len = meta.len();
    if offset > file_len || file_len == 0 {
        writer.write_all(&0u64.to_be_bytes()).await?;
        writer.flush().await?;
        return Ok(());
    }
    let remaining = file_len - offset;
    writer.write_all(&remaining.to_be_bytes()).await?;
    writer.flush().await?;
    if remaining == 0 {
        return Ok(());
    }
    let mut file = tokio::fs::File::open(&path).await?;
    if offset > 0 {
        file.seek(std::io::SeekFrom::Start(offset)).await?;
    }
    let mut buf = vec![0u8; MEDIA_STREAM_CHUNK_SIZE];
    let mut left = remaining;
    while left > 0 {
        let to_read = (buf.len() as u64).min(left) as usize;
        let n = file.read(&mut buf[..to_read]).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        left -= n as u64;
    }
    writer.flush().await?;
    Ok(())
}

/// Receives raw encrypted SCMF ciphertext starting at `offset` directly into `dest_path`,
/// updating `progress` after every chunk and enforcing a 60s inactivity timeout per read.
pub async fn receive_media_stream<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    dest_path: &std::path::Path,
    offset: u64,
    progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
) -> Result<u64> {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
    let mut len_buf = [0u8; 8];
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        reader.read_exact(&mut len_buf),
    )
    .await
    .map_err(|_| NetError::Transport("media stream header timeout".into()))??;
    let remaining = u64::from_be_bytes(len_buf);
    if remaining == 0 {
        return Err(NetError::NotFound("peer does not have requested media blob".into()));
    }

    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(offset == 0)
        .open(dest_path)
        .await?;
    if offset > 0 {
        file.seek(std::io::SeekFrom::Start(offset)).await?;
    }
    let mut buf = vec![0u8; MEDIA_STREAM_CHUNK_SIZE];
    let mut written = 0u64;
    progress.store(offset, Ordering::Relaxed);
    while written < remaining {
        let to_read = (buf.len() as u64).min(remaining - written) as usize;
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            reader.read(&mut buf[..to_read]),
        )
        .await
        .map_err(|_| NetError::Transport("media stream stalled (60s inactivity)".into()))??;
        if n == 0 {
            return Err(NetError::Transport(format!(
                "media stream closed early ({} / {} bytes)",
                offset + written,
                offset + remaining
            )));
        }
        file.write_all(&buf[..n]).await?;
        written += n as u64;
        progress.store(offset + written, Ordering::Relaxed);
    }
    file.flush().await?;
    Ok(offset + written)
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
