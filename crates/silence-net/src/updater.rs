use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{NetError, Result};

pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/C4BRA/silencecord/releases/latest/download/release-manifest.json";
pub const DEFAULT_RELEASE_PUBKEY_HEX: Option<&str> = option_env!("SILENCECORD_RELEASE_PUBKEY");
pub const MANIFEST_SIGNING_DOMAIN: &[u8] = b"silencecord-release-manifest-v1\n";
const MAX_ARCHIVE_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTarget {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    /// `"tar.gz"` or `"zip"`.
    pub archive: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub released_at: String,
    pub notes: String,
    pub targets: BTreeMap<String, ReleaseTarget>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    UpdateAvailable {
        current_version: String,
        latest_version: String,
        notes: String,
        target: ReleaseTarget,
    },
}

#[derive(Clone, Debug, Default)]
pub struct DownloadProgress {
    downloaded: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
}

impl DownloadProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self, total: u64) {
        self.downloaded.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn set_downloaded(&self, bytes: u64) {
        self.downloaded.store(bytes, Ordering::Relaxed);
    }

    pub fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn downloaded(&self) -> u64 {
        self.downloaded.load(Ordering::Relaxed)
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn fraction(&self) -> f32 {
        let total = self.total();
        if total == 0 {
            return 0.0;
        }
        (self.downloaded() as f64 / total as f64).clamp(0.0, 1.0) as f32
    }
}

pub fn parse_semver(raw: &str) -> Result<(u64, u64, u64)> {
    let trimmed = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let core = trimmed.split('-').next().unwrap_or(trimmed);
    let core = core.split('+').next().unwrap_or(core);
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| NetError::InvalidState(format!("invalid semver: {raw}")))?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| NetError::InvalidState(format!("invalid semver: {raw}")))?;
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| NetError::InvalidState(format!("invalid semver: {raw}")))?;
    if parts.next().is_some() {
        return Err(NetError::InvalidState(format!("invalid semver: {raw}")));
    }
    Ok((major, minor, patch))
}

pub fn current_target_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-arm64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "macos-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-arm64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "unknown"
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sign_manifest_bytes(signing_key_hex: &str, manifest_bytes: &[u8]) -> Result<(String, String)> {
    let raw = hex::decode(signing_key_hex.trim())
        .map_err(|e| NetError::InvalidState(format!("invalid signing key hex: {e}")))?;
    let seed: [u8; 32] = raw
        .try_into()
        .map_err(|_| NetError::InvalidState("signing key must be 32 bytes (64 hex chars)".into()))?;
    let sk = SigningKey::from_bytes(&seed);
    let mut msg = Vec::with_capacity(MANIFEST_SIGNING_DOMAIN.len() + manifest_bytes.len());
    msg.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
    msg.extend_from_slice(manifest_bytes);
    let sig = sk.sign(&msg);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    Ok((hex::encode(sig.to_bytes()), pk_hex))
}

pub fn verify_manifest_signature(
    pubkey_hex: &str,
    manifest_bytes: &[u8],
    sig_hex: &str,
) -> Result<()> {
    let pk_raw = hex::decode(pubkey_hex.trim())
        .map_err(|e| NetError::InvalidState(format!("invalid release pubkey hex: {e}")))?;
    let pk_bytes: [u8; 32] = pk_raw
        .try_into()
        .map_err(|_| NetError::InvalidState("release pubkey must be 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| NetError::InvalidState(format!("invalid Ed25519 release pubkey: {e}")))?;

    let sig_raw = hex::decode(sig_hex.trim())
        .map_err(|e| NetError::InvalidState(format!("invalid manifest signature hex: {e}")))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| NetError::InvalidState("manifest signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let mut msg = Vec::with_capacity(MANIFEST_SIGNING_DOMAIN.len() + manifest_bytes.len());
    msg.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
    msg.extend_from_slice(manifest_bytes);
    vk.verify(&msg, &sig)
        .map_err(|_| NetError::InvalidState("release manifest Ed25519 signature verification failed".into()))
}

pub fn is_localhost_http(url: &str) -> bool {
    let u = url.trim().to_ascii_lowercase();
    u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost")
}

fn validate_download_url(url: &str, allow_localhost_http: bool) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.to_ascii_lowercase().starts_with("https://") {
        return Ok(());
    }
    if allow_localhost_http && is_localhost_http(trimmed) {
        return Ok(());
    }
    Err(NetError::InvalidState(format!(
        "refusing insecure non-HTTPS update URL: {trimmed}"
    )))
}

fn build_http_client(current_version: &str) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(format!("silencecord-client/{current_version}"))
        .build()
        .map_err(NetError::Http)
}

pub async fn check_for_update(
    manifest_url: &str,
    pubkey_hex: &str,
    current_version: &str,
    target_key: &str,
) -> Result<UpdateCheckResult> {
    if pubkey_hex.trim().is_empty() {
        return Err(NetError::InvalidState(
            "release verification public key is not configured".into(),
        ));
    }
    let allow_localhost = is_localhost_http(manifest_url);
    validate_download_url(manifest_url, allow_localhost)?;

    let client = build_http_client(current_version)?;
    let sig_url = format!("{manifest_url}.sig");

    let manifest_resp = client.get(manifest_url).send().await?;
    if !manifest_resp.status().is_success() {
        return Err(NetError::Transport(format!(
            "update manifest request failed (HTTP {})",
            manifest_resp.status()
        )));
    }
    let manifest_bytes = manifest_resp.bytes().await?;

    let sig_resp = client.get(&sig_url).send().await?;
    if !sig_resp.status().is_success() {
        return Err(NetError::Transport(format!(
            "update signature request failed (HTTP {})",
            sig_resp.status()
        )));
    }
    let sig_text = sig_resp.text().await?;

    // Verify cryptographic signature BEFORE parsing JSON.
    verify_manifest_signature(pubkey_hex, &manifest_bytes, sig_text.trim())?;

    let manifest: ReleaseManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| NetError::InvalidState(format!("invalid release manifest JSON: {e}")))?;

    let current = parse_semver(current_version)?;
    let remote = parse_semver(&manifest.version)?;
    if remote > current {
        let target = manifest
            .targets
            .get(target_key)
            .cloned()
            .ok_or_else(|| {
                NetError::NotFound(format!(
                    "release v{} has no build for platform '{target_key}'",
                    manifest.version
                ))
            })?;
        validate_download_url(&target.url, allow_localhost)?;
        Ok(UpdateCheckResult::UpdateAvailable {
            current_version: current_version.to_string(),
            latest_version: manifest.version,
            notes: manifest.notes,
            target,
        })
    } else {
        Ok(UpdateCheckResult::UpToDate {
            current_version: current_version.to_string(),
            latest_version: manifest.version,
        })
    }
}

pub async fn download_and_verify_archive(
    target: &ReleaseTarget,
    allow_localhost_http: bool,
    progress: DownloadProgress,
) -> Result<Vec<u8>> {
    validate_download_url(&target.url, allow_localhost_http)?;
    progress.reset(target.size);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent("silencecord-client-updater")
        .build()
        .map_err(NetError::Http)?;

    let mut resp = client.get(&target.url).send().await?;
    if !resp.status().is_success() {
        return Err(NetError::Transport(format!(
            "update download failed (HTTP {})",
            resp.status()
        )));
    }
    if target.size == 0 {
        if let Some(len) = resp.content_length() {
            progress.set_total(len);
        }
    }

    let mut out = Vec::new();
    let mut hasher = Sha256::new();
    while let Some(chunk) = resp.chunk().await? {
        let next_len = (out.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > MAX_ARCHIVE_BYTES {
            return Err(NetError::InvalidState(
                "update archive exceeds 200 MiB safety limit".into(),
            ));
        }
        hasher.update(&chunk);
        out.extend_from_slice(&chunk);
        progress.set_downloaded(next_len);
    }

    let got_sha = hex::encode(hasher.finalize());
    let expected_sha = target.sha256.trim().to_ascii_lowercase();
    if got_sha != expected_sha {
        return Err(NetError::InvalidState(format!(
            "update SHA-256 mismatch (expected {expected_sha}, got {got_sha})"
        )));
    }
    Ok(out)
}

fn is_safe_archive_path(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

pub fn extract_binary_from_archive(
    archive_bytes: &[u8],
    archive_kind: &str,
    expected_bin_name: &str,
) -> Result<Vec<u8>> {
    match archive_kind.trim().to_ascii_lowercase().as_str() {
        "tar.gz" | "tgz" => {
            let gz = GzDecoder::new(Cursor::new(archive_bytes));
            let mut archive = tar::Archive::new(gz);
            for entry_res in archive
                .entries()
                .map_err(|e| NetError::InvalidState(format!("invalid tar.gz archive: {e}")))?
            {
                let mut entry = entry_res
                    .map_err(|e| NetError::InvalidState(format!("corrupt tar entry: {e}")))?;
                let path = entry
                    .path()
                    .map_err(|e| NetError::InvalidState(format!("invalid tar path: {e}")))?;
                if !is_safe_archive_path(&path) {
                    return Err(NetError::InvalidState(format!(
                        "unsafe path in update archive: {}",
                        path.display()
                    )));
                }
                let matches_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n == expected_bin_name)
                    .unwrap_or(false);
                if matches_name && entry.header().entry_type().is_file() {
                    let mut buf = Vec::new();
                    entry
                        .by_ref()
                        .take(MAX_ARCHIVE_BYTES + 1)
                        .read_to_end(&mut buf)?;
                    if buf.len() as u64 > MAX_ARCHIVE_BYTES {
                        return Err(NetError::InvalidState(
                            "extracted binary exceeds safety limit".into(),
                        ));
                    }
                    return Ok(buf);
                }
            }
            Err(NetError::NotFound(format!(
                "binary '{expected_bin_name}' not found in tar.gz archive"
            )))
        }
        "zip" => {
            let reader = Cursor::new(archive_bytes);
            let mut archive = zip::ZipArchive::new(reader)
                .map_err(|e| NetError::InvalidState(format!("invalid zip archive: {e}")))?;
            for idx in 0..archive.len() {
                let mut file = archive
                    .by_index(idx)
                    .map_err(|e| NetError::InvalidState(format!("corrupt zip entry: {e}")))?;
                let Some(path) = file.enclosed_name() else {
                    return Err(NetError::InvalidState(
                        "unsafe path in zip update archive".into(),
                    ));
                };
                if !is_safe_archive_path(&path) {
                    return Err(NetError::InvalidState(format!(
                        "unsafe path in zip update archive: {}",
                        path.display()
                    )));
                }
                let matches_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n == expected_bin_name)
                    .unwrap_or(false);
                if matches_name && file.is_file() {
                    let mut buf = Vec::new();
                    file.by_ref()
                        .take(MAX_ARCHIVE_BYTES + 1)
                        .read_to_end(&mut buf)?;
                    if buf.len() as u64 > MAX_ARCHIVE_BYTES {
                        return Err(NetError::InvalidState(
                            "extracted binary exceeds safety limit".into(),
                        ));
                    }
                    return Ok(buf);
                }
            }
            Err(NetError::NotFound(format!(
                "binary '{expected_bin_name}' not found in zip archive"
            )))
        }
        other => Err(NetError::InvalidState(format!(
            "unsupported update archive format: {other}"
        ))),
    }
}

pub fn replace_executable_at(target_exe: &Path, new_binary_bytes: &[u8]) -> Result<()> {
    let parent = target_exe
        .parent()
        .ok_or_else(|| NetError::InvalidState("executable has no parent directory".into()))?;
    let file_name = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| NetError::InvalidState("executable has invalid filename".into()))?;
    let tmp_path = parent.join(format!(".{file_name}.update.tmp"));

    std::fs::write(&tmp_path, new_binary_bytes).map_err(|e| {
        NetError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "cannot write update to {} (ensure app directory is writable): {e}",
                tmp_path.display()
            ),
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))?;
        if let Err(e) = std::fs::rename(&tmp_path, target_exe) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(NetError::Io(e));
        }
    }

    #[cfg(windows)]
    {
        let backup_path = parent.join(format!("{file_name}.old.exe"));
        let _ = std::fs::remove_file(&backup_path);
        if target_exe.exists() {
            if let Err(e) = std::fs::rename(target_exe, &backup_path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(NetError::Io(e));
            }
        }
        if let Err(e) = std::fs::rename(&tmp_path, target_exe) {
            if backup_path.exists() {
                let _ = std::fs::rename(&backup_path, target_exe);
            }
            let _ = std::fs::remove_file(&tmp_path);
            return Err(NetError::Io(e));
        }
    }

    Ok(())
}

pub fn install_update_for_current_exe(archive_bytes: &[u8], archive_kind: &str) -> Result<PathBuf> {
    let exe_path = std::env::current_exe()?;
    let expected_name = if cfg!(windows) {
        "silencecord-client.exe"
    } else {
        "silencecord-client"
    };
    let bin_bytes = extract_binary_from_archive(archive_bytes, archive_kind, expected_name)?;
    replace_executable_at(&exe_path, &bin_bytes)?;
    Ok(exe_path)
}

pub fn relaunch_and_exit(exe_path: &Path) -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    std::process::Command::new(exe_path).args(args).spawn()?;
    std::process::exit(0);
}

pub fn cleanup_old_binary() {
    let Ok(exe_path) = std::env::current_exe() else {
        return;
    };
    let Some(parent) = exe_path.parent() else {
        return;
    };
    let Some(file_name) = exe_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let _ = std::fs::remove_file(parent.join(format!("{file_name}.old.exe")));
    let _ = std::fs::remove_file(parent.join(format!(".{file_name}.update.tmp")));
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn make_tar_gz(bin_name: &str, data: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, bin_name, data).unwrap();
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    fn make_zip(bin_name: &str, data: &[u8]) -> Vec<u8> {
        let cursor = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file(bin_name, opts).unwrap();
        zip.write_all(data).unwrap();
        zip.finish().unwrap().into_inner()
    }

    async fn spawn_static_server(routes: Vec<(String, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let map: Arc<BTreeMap<String, Vec<u8>>> = Arc::new(routes.into_iter().collect());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let map_c = Arc::clone(&map);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = map_c.get(path) {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }

    #[test]
    fn semver_ordering_and_prefixes() {
        assert!(parse_semver("0.1.0").unwrap() < parse_semver("0.1.1").unwrap());
        assert!(parse_semver("v0.1.1").unwrap() < parse_semver("0.2.0").unwrap());
        assert!(parse_semver("0.2.9").unwrap() < parse_semver("v1.0.0").unwrap());
        assert_eq!(parse_semver("v1.2.3-rc1").unwrap(), (1, 2, 3));
        assert!(parse_semver("1.2").is_err());
    }

    #[test]
    fn manifest_signature_verifies_and_rejects_tampering() {
        let seed = [42u8; 32];
        let sk_hex = hex::encode(seed);
        let manifest = br#"{"version":"0.1.1"}"#;
        let (sig, pk) = sign_manifest_bytes(&sk_hex, manifest).unwrap();
        verify_manifest_signature(&pk, manifest, &sig).unwrap();

        let tampered = br#"{"version":"0.1.2"}"#;
        assert!(verify_manifest_signature(&pk, tampered, &sig).is_err());

        let (_, wrong_pk) = sign_manifest_bytes(&hex::encode([7u8; 32]), manifest).unwrap();
        assert!(verify_manifest_signature(&wrong_pk, manifest, &sig).is_err());
    }

    #[test]
    fn extract_tar_gz_and_zip_work() {
        let payload = b"#!/bin/sh\necho upgraded\n";
        let tgz = make_tar_gz("silencecord-client", payload);
        assert_eq!(
            extract_binary_from_archive(&tgz, "tar.gz", "silencecord-client").unwrap(),
            payload
        );
        let zp = make_zip("silencecord-client.exe", payload);
        assert_eq!(
            extract_binary_from_archive(&zp, "zip", "silencecord-client.exe").unwrap(),
            payload
        );
    }

    #[tokio::test]
    async fn signed_update_end_to_end_download_verify_and_atomic_replace() {
        let seed = [9u8; 32];
        let sk_hex = hex::encode(seed);
        let new_bin = b"SILENCECORD_BINARY_V011_PAYLOAD";
        let archive = make_tar_gz("silencecord-client", new_bin);
        let archive_sha = sha256_hex(&archive);

        // First pick an ephemeral server via placeholder manifest, then sign real URL.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let base_url = format!("http://127.0.0.1:{port}");
        let archive_url = format!("{base_url}/silencecord-client-test.tar.gz");
        let manifest_url = format!("{base_url}/release-manifest.json");

        let mut targets = BTreeMap::new();
        targets.insert(
            "test-target".into(),
            ReleaseTarget {
                url: archive_url.clone(),
                sha256: archive_sha.clone(),
                size: archive.len() as u64,
                archive: "tar.gz".into(),
            },
        );
        let manifest = ReleaseManifest {
            version: "0.1.1".into(),
            released_at: "2026-12-27T00:00:00Z".into(),
            notes: "Security fixes".into(),
            targets,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let (sig_hex, pk_hex) = sign_manifest_bytes(&sk_hex, &manifest_bytes).unwrap();

        let _ = spawn_static_server(vec![]).await;
        // Bind directly to our chosen port for this test.
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let routes: Arc<BTreeMap<String, Vec<u8>>> = Arc::new(
            vec![
                ("/release-manifest.json".to_string(), manifest_bytes),
                ("/release-manifest.json.sig".to_string(), sig_hex.into_bytes()),
                ("/silencecord-client-test.tar.gz".to_string(), archive),
            ]
            .into_iter()
            .collect(),
        );
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let map_c = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = map_c.get(path) {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let up_to_date = check_for_update(&manifest_url, &pk_hex, "0.1.1", "test-target")
            .await
            .unwrap();
        assert!(matches!(up_to_date, UpdateCheckResult::UpToDate { .. }));

        let avail = check_for_update(&manifest_url, &pk_hex, "0.1.0", "test-target")
            .await
            .unwrap();
        let target = match avail {
            UpdateCheckResult::UpdateAvailable { target, latest_version, .. } => {
                assert_eq!(latest_version, "0.1.1");
                target
            }
            _ => panic!("expected UpdateAvailable"),
        };

        let progress = DownloadProgress::new();
        let downloaded = download_and_verify_archive(&target, true, progress.clone())
            .await
            .unwrap();
        assert_eq!(progress.fraction(), 1.0);

        let extracted =
            extract_binary_from_archive(&downloaded, &target.archive, "silencecord-client")
                .unwrap();
        let tmp_dir = std::env::temp_dir().join(format!(
            "silencecord-updater-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let fake_exe = tmp_dir.join("silencecord-client");
        std::fs::write(&fake_exe, b"OLD_BINARY").unwrap();

        replace_executable_at(&fake_exe, &extracted).unwrap();
        assert_eq!(std::fs::read(&fake_exe).unwrap(), new_bin);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&fake_exe).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111);
        }

        // Tampered hash must be rejected.
        let mut bad_target = target;
        bad_target.sha256 = "0".repeat(64);
        assert!(download_and_verify_archive(&bad_target, true, DownloadProgress::new())
            .await
            .is_err());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
