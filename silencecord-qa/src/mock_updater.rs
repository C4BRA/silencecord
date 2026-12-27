use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use flate2::write::GzEncoder;
use flate2::Compression;
use silence_net::updater::{
    current_target_key, sha256_hex, sign_manifest_bytes, ReleaseManifest, ReleaseTarget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

#[derive(Clone, Debug)]
pub enum MockUpdateMode {
    TamperedSig,
    UpToDate,
    UpdateAvailable { version: String, notes: String },
    HttpError(u16),
}

pub struct MockUpdateServer {
    base_url: String,
    pubkey_hex: String,
    signing_key_hex: String,
    mode: Arc<RwLock<MockUpdateMode>>,
    archive_bytes: Arc<Vec<u8>>,
    _task: tokio::task::JoinHandle<()>,
}

impl Drop for MockUpdateServer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

impl MockUpdateServer {
    pub async fn start(initial_mode: MockUpdateMode) -> std::io::Result<Self> {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&[0x42; 32]);
        let sk = SigningKey::from_bytes(&seed);
        let signing_key_hex = hex::encode(seed);
        let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());

        let target_key = current_target_key();
        let archive_bytes = Arc::new(build_dummy_archive(target_key));

        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let base_url = format!("http://127.0.0.1:{port}");
        let mode = Arc::new(RwLock::new(initial_mode));

        let m_bg = Arc::clone(&mode);
        let arch_bg = Arc::clone(&archive_bytes);
        let sk_bg = signing_key_hex.clone();
        let base_bg = base_url.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let m = Arc::clone(&m_bg);
                let arch = Arc::clone(&arch_bg);
                let sk_c = sk_bg.clone();
                let b = base_bg.clone();
                tokio::spawn(async move {
                    let _ = serve_conn(&mut stream, m, arch, &sk_c, &b).await;
                });
            }
        });

        Ok(Self {
            base_url,
            pubkey_hex,
            signing_key_hex,
            mode,
            archive_bytes,
            _task: task,
        })
    }

    pub fn manifest_url(&self) -> String {
        format!("{}/release-manifest.json", self.base_url)
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    pub fn signing_key_hex(&self) -> &str {
        &self.signing_key_hex
    }

    pub async fn set_mode(&self, mode: MockUpdateMode) {
        *self.mode.write().await = mode;
    }

    pub fn archive_len(&self) -> usize {
        self.archive_bytes.len()
    }
}

fn build_dummy_archive(target_key: &str) -> Vec<u8> {
    let payload = b"#!/bin/sh\necho silencecord-updated\n";
    if target_key.starts_with("windows") {
        let mut cur = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut cur);
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("silencecord-client.exe", opts).unwrap();
            z.write_all(payload).unwrap();
            z.finish().unwrap();
        }
        cur.into_inner()
    } else {
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "silencecord-client", &payload[..])
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    }
}

async fn serve_conn(
    stream: &mut tokio::net::TcpStream,
    mode: Arc<RwLock<MockUpdateMode>>,
    archive: Arc<Vec<u8>>,
    signing_key_hex: &str,
    base_url: &str,
) -> std::io::Result<()> {
    let mut buf = [0u8; 2048];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/");

    let current_mode = mode.read().await.clone();
    if let MockUpdateMode::HttpError(code) = current_mode {
        let resp = format!("HTTP/1.1 {code} Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror");
        return stream.write_all(resp.as_bytes()).await;
    }

    let target_key = current_target_key().to_string();
    let archive_ext = if target_key.starts_with("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    let (version, notes) = match &current_mode {
        MockUpdateMode::TamperedSig | MockUpdateMode::UpToDate => (
            env!("CARGO_PKG_VERSION").to_string(),
            "Up to date".to_string(),
        ),
        MockUpdateMode::UpdateAvailable { version, notes } => (version.clone(), notes.clone()),
        MockUpdateMode::HttpError(_) => unreachable!(),
    };
    let mut targets = BTreeMap::new();
    targets.insert(
        target_key.clone(),
        ReleaseTarget {
            url: format!("{base_url}/silencecord-client.{archive_ext}"),
            sha256: sha256_hex(&archive),
            size: archive.len() as u64,
            archive: archive_ext.to_string(),
        },
    );
    let manifest = ReleaseManifest {
        version,
        released_at: "2026-12-27T00:00:00Z".into(),
        notes,
        targets,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let (mut sig_hex, _) = sign_manifest_bytes(signing_key_hex, &manifest_bytes).unwrap();
    if matches!(current_mode, MockUpdateMode::TamperedSig) {
        sig_hex = "00".repeat(64);
    }

    match path {
        "/release-manifest.json" => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                manifest_bytes.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(&manifest_bytes).await
        }
        "/release-manifest.json.sig" => {
            let b = sig_hex.as_bytes();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(b).await
        }
        p if p.starts_with("/silencecord-client.") => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                archive.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(&archive).await
        }
        _ => {
            stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
        }
    }
}
