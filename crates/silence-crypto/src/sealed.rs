use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::{CryptoError, Result};

/// Fixed traffic-analysis-resistant bucket sizes (bytes).
pub const BUCKETS: [usize; 5] = [256, 1024, 4096, 16384, 65536];

/// Pads arbitrary payload into the smallest fixed bucket with a 4-byte LE length prefix
/// and random padding bytes. Payloads larger than 65,532 bytes are rounded up to the next
/// 16 KiB boundary.
pub fn pad_to_bucket(data: &[u8]) -> Result<Vec<u8>> {
    let needed = data
        .len()
        .checked_add(4)
        .ok_or(CryptoError::InvalidPadding)?;
    let target = BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .unwrap_or_else(|| needed.div_ceil(16384) * 16384);

    let mut out = vec![0u8; target];
    out[..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    out[4..4 + data.len()].copy_from_slice(data);
    if target > 4 + data.len() {
        getrandom::fill(&mut out[4 + data.len()..]).map_err(|e| CryptoError::Rng(e.to_string()))?;
    }
    Ok(out)
}

pub fn unpad_from_bucket(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 4 {
        return Err(CryptoError::InvalidPadding);
    }
    let len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + len > padded.len() {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(padded[4..4 + len].to_vec())
}

/// Anonymous sealed-sender encryption to a recipient's X25519 public key.
/// Wire format: `[ephemeral_pub (32)] [nonce (24)] [ciphertext + poly1305_tag]`.
/// Plaintext is automatically padded to a fixed bucket before encryption.
pub fn seal_to_recipient(recipient_x25519: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut padded = pad_to_bucket(plaintext)?;
    let eph_secret = EphemeralSecret::random();
    let eph_pub = X25519PublicKey::from(&eph_secret);
    let peer_pub = X25519PublicKey::from(*recipient_x25519);
    let shared = eph_secret.diffie_hellman(&peer_pub);

    let mut kdf_input = Vec::with_capacity(96);
    kdf_input.extend_from_slice(shared.as_bytes());
    kdf_input.extend_from_slice(eph_pub.as_bytes());
    kdf_input.extend_from_slice(recipient_x25519);
    let mut sym_key = blake3::derive_key("silencecord-sealed-sender-v1", &kdf_input);
    kdf_input.zeroize();

    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes).map_err(|e| CryptoError::Rng(e.to_string()))?;

    let key = Key::from(sym_key);
    let nonce = XNonce::from(nonce_bytes);
    let cipher = XChaCha20Poly1305::new(&key);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &padded,
                aad: eph_pub.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    sym_key.zeroize();
    padded.zeroize();

    let mut out = Vec::with_capacity(32 + 24 + ct.len());
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_sealed(recipient_secret: &StaticSecret, sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 32 + 24 + 16 {
        return Err(CryptoError::DecryptFailed);
    }
    let eph_pub_bytes: [u8; 32] = sealed[..32].try_into().unwrap();
    let nonce_bytes: [u8; 24] = sealed[32..56].try_into().unwrap();
    let ct = &sealed[56..];

    let eph_pub = X25519PublicKey::from(eph_pub_bytes);
    let my_pub = X25519PublicKey::from(recipient_secret);
    let shared = recipient_secret.diffie_hellman(&eph_pub);

    let mut kdf_input = Vec::with_capacity(96);
    kdf_input.extend_from_slice(shared.as_bytes());
    kdf_input.extend_from_slice(eph_pub.as_bytes());
    kdf_input.extend_from_slice(my_pub.as_bytes());
    let mut sym_key = blake3::derive_key("silencecord-sealed-sender-v1", &kdf_input);
    kdf_input.zeroize();

    let key = Key::from(sym_key);
    let nonce = XNonce::from(nonce_bytes);
    let cipher = XChaCha20Poly1305::new(&key);
    let mut padded = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct,
                aad: &eph_pub_bytes,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)?;
    sym_key.zeroize();

    let res = unpad_from_bucket(&padded);
    padded.zeroize();
    res
}

/// Encrypts local at-rest database fields with XChaCha20-Poly1305 + domain-bound AAD.
/// Format: `[nonce (24)] [ciphertext + tag]`.
pub fn encrypt_at_rest(master_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes).map_err(|e| CryptoError::Rng(e.to_string()))?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*master_key));
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_at_rest(master_key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 24 + 16 {
        return Err(CryptoError::DecryptFailed);
    }
    let nonce_bytes: [u8; 24] = blob[..24].try_into().unwrap();
    let ct = &blob[24..];
    let cipher = XChaCha20Poly1305::new(&Key::from(*master_key));
    cipher
        .decrypt(
            &XNonce::from(nonce_bytes),
            Payload { msg: ct, aad },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}
