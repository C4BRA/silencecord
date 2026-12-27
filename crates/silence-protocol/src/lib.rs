pub mod dag;
pub mod types;
pub mod uri;

pub use dag::{order_dag_messages, HybridLogicalClock};
pub use types::*;
pub use uri::{decode_contact_uri, decode_invite_uri, encode_contact_uri, encode_invite_uri, ContactLink, InviteLink};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde::{de::DeserializeOwned, Serialize};
use std::io::{Read, Write};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("compression error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] silence_crypto::CryptoError),
    #[error("invalid URI: {0}")]
    InvalidUri(String),
    #[error("invalid packet: {0}")]
    InvalidPacket(String),
    #[error("signature verification failed")]
    InvalidSignature,
}

pub type Result<T> = std::result::Result<T, ProtocolError>;

const WIRE_FLAG_RAW: u8 = 0;
const WIRE_FLAG_DEFLATE: u8 = 1;

/// Compactly serializes a value with `postcard` and applies pure-Rust Deflate
/// compression only when it actually reduces payload size.
pub fn pack_payload<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let raw = postcard::to_allocvec(value)?;
    if raw.len() >= 48 {
        let mut encoder = DeflateEncoder::new(Vec::with_capacity(raw.len()), Compression::fast());
        encoder.write_all(&raw)?;
        let compressed = encoder.finish()?;
        if compressed.len() < raw.len() {
            let mut out = Vec::with_capacity(1 + compressed.len());
            out.push(WIRE_FLAG_DEFLATE);
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }
    let mut out = Vec::with_capacity(1 + raw.len());
    out.push(WIRE_FLAG_RAW);
    out.extend_from_slice(&raw);
    Ok(out)
}

pub fn unpack_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (&flag, body) = bytes
        .split_first()
        .ok_or_else(|| ProtocolError::InvalidPacket("empty payload".into()))?;
    match flag {
        WIRE_FLAG_RAW => Ok(postcard::from_bytes(body)?),
        WIRE_FLAG_DEFLATE => {
            let mut decoder = DeflateDecoder::new(body);
            // Cap decompression to 16 MiB to prevent zip-bomb DoS.
            let mut raw = Vec::new();
            decoder.by_ref().take(16 * 1024 * 1024 + 1).read_to_end(&mut raw)?;
            if raw.len() > 16 * 1024 * 1024 {
                return Err(ProtocolError::InvalidPacket("decompressed payload exceeds limit".into()));
            }
            Ok(postcard::from_bytes(&raw)?)
        }
        other => Err(ProtocolError::InvalidPacket(format!(
            "unknown compression flag: {other}"
        ))),
    }
}

pub fn current_timestamp_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
