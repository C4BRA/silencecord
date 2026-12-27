use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use silence_protocol::WirePacket;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use crate::{read_framed_packet, write_framed_packet, NetError, NetStatus, Result, Transport};

type IncomingItem = (WirePacket, Option<oneshot::Sender<WirePacket>>);

/// Localhost TCP transport used exclusively for deterministic multi-peer tests
/// and `--dev-transport local` side-by-side development.
pub struct LocalTcpTransport {
    addr: String,
    blobs_dir: Arc<std::sync::RwLock<Option<std::path::PathBuf>>>,
    incoming_rx: Mutex<Option<mpsc::UnboundedReceiver<IncomingItem>>>,
}

impl LocalTcpTransport {
    pub async fn bind(port: u16) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let local_addr = listener.local_addr()?;
        let addr = format!("127.0.0.1:{}", local_addr.port());
        let (tx, rx) = mpsc::unbounded_channel::<IncomingItem>();
        let blobs_dir: Arc<std::sync::RwLock<Option<std::path::PathBuf>>> =
            Arc::new(std::sync::RwLock::new(None));
        let blobs_in = Arc::clone(&blobs_dir);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let tx_c = tx.clone();
                let blobs_c = Arc::clone(&blobs_in);
                tokio::spawn(async move {
                    if let Ok(pkt) = read_framed_packet(&mut stream).await {
                        if let WirePacket::MediaStreamReq { media_id, offset } = pkt {
                            let dir = blobs_c.read().ok().and_then(|g| g.clone());
                            let _ =
                                crate::serve_media_stream(&mut stream, dir, media_id, offset).await;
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
                            if let Ok(reply) = tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                reply_rx,
                            )
                            .await
                            {
                                if let Ok(r) = reply {
                                    let _ = write_framed_packet(&mut stream, &r).await;
                                }
                            }
                        } else {
                            let _ = tx_c.send((pkt, None));
                        }
                    }
                });
            }
        });

        Ok(Self {
            addr,
            blobs_dir,
            incoming_rx: Mutex::new(Some(rx)),
        })
    }
}

#[async_trait]
impl Transport for LocalTcpTransport {
    fn my_address(&self) -> String {
        self.addr.clone()
    }

    fn status(&self) -> NetStatus {
        NetStatus::LocalDev(self.addr.clone())
    }

    async fn send_packet(&self, target_addr: &str, packet: &WirePacket) -> Result<()> {
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            TcpStream::connect(target_addr),
        )
        .await
        .map_err(|_| NetError::Transport(format!("connect timeout: {target_addr}")))??;
        write_framed_packet(&mut stream, packet).await
    }

    async fn request_packet(
        &self,
        target_addr: &str,
        packet: &WirePacket,
    ) -> Result<Option<WirePacket>> {
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            TcpStream::connect(target_addr),
        )
        .await
        .map_err(|_| NetError::Transport(format!("connect timeout: {target_addr}")))??;
        write_framed_packet(&mut stream, packet).await?;
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            read_framed_packet(&mut stream),
        )
        .await
        .map_err(|_| NetError::Transport("response timeout".into()))??;
        Ok(Some(resp))
    }

    fn take_incoming(&self) -> Option<mpsc::UnboundedReceiver<IncomingItem>> {
        self.incoming_rx.lock().ok()?.take()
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
            std::time::Duration::from_secs(5),
            TcpStream::connect(target_addr),
        )
        .await
        .map_err(|_| NetError::Transport(format!("connect timeout: {target_addr}")))??;
        let req = WirePacket::MediaStreamReq { media_id, offset };
        write_framed_packet(&mut stream, &req).await?;
        crate::receive_media_stream(&mut stream, dest_path, offset, progress).await
    }
}
