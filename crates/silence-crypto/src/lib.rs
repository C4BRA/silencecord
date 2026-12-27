pub mod identity;
pub mod mls;
pub mod sealed;
pub mod streaming;

pub use identity::{IdentityKeys, KeychainStore, PublicIdentity};
pub use mls::{AddMembersOutput, JoinedGroupInfo, MlsEngine, ProcessedMlsMessage};
pub use sealed::{
    decrypt_at_rest, encrypt_at_rest, open_sealed, pad_to_bucket, seal_to_recipient,
    unpad_from_bucket,
};
pub use streaming::{
    encrypt_bytes, encrypt_stream, DecryptingReader, MediaCryptoSummary, DEFAULT_CHUNK_SIZE,
    SCMF_MAGIC,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed (corrupted or tampered ciphertext)")]
    DecryptFailed,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("invalid padding or bucket format")]
    InvalidPadding,
    #[error("invalid media container format: {0}")]
    InvalidFormat(String),
    #[error("MLS protocol error: {0}")]
    Mls(String),
    #[error("MLS group not found")]
    GroupNotFound,
    #[error("keychain / storage error: {0}")]
    Storage(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("random number generation failed: {0}")]
    Rng(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
