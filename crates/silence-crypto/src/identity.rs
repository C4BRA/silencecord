use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, Result};

const SAFETY_EMOJIS: [&str; 64] = [
    "🦊", "🐺", "🦉", "🐢", "🐬", "🐙", "🐝", "🦋", "🌲", "🍄", "🌵", "🌻", "🍀", "🍁", "🌊", "🔥",
    "🌙", "⭐", "⚡", "❄️", "🌈", "☄️", "🪐", "⛰️", "🔒", "🔑", "🛡️", "🧭", "⚓", "🚀", "🎈", "🎯",
    "🎸", "🎹", "🥁", "🎺", "🎨", "🧩", "♟️", "🎲", "📚", "🕯️", "💎", "🔮", "⚙️", "🧪", "🔬", "🔭",
    "🍎", "🍋", "🍇", "🍉", "🍓", "🥑", "☕", "🍵", "🏠", "🏰", "🌉", "⛵", "🚲", "🚂", "✈️", "🛰️",
];

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PublicIdentity {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
}

impl PublicIdentity {
    pub fn fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"silencecord-identity-fp-v1");
        hasher.update(&self.ed25519_pub);
        hasher.update(&self.x25519_pub);
        let hash = hasher.finalize();
        hex::encode(&hash.as_bytes()[..16])
    }

    pub fn short_id(&self) -> String {
        self.fingerprint()[..12].to_string()
    }

    /// Computes a symmetric safety number and emoji fingerprint between two peers.
    /// Both Alice.safety_number(&Bob) and Bob.safety_number(&Alice) produce identical output.
    pub fn safety_number(&self, other: &PublicIdentity) -> String {
        let (a, b) = if (&self.ed25519_pub, &self.x25519_pub) <= (&other.ed25519_pub, &other.x25519_pub)
        {
            (self, other)
        } else {
            (other, self)
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"silencecord-safety-number-v1");
        hasher.update(&a.ed25519_pub);
        hasher.update(&a.x25519_pub);
        hasher.update(&b.ed25519_pub);
        hasher.update(&b.x25519_pub);
        let digest = hasher.finalize();
        let bytes = digest.as_bytes();

        let emojis: Vec<&str> = (0..6)
            .map(|i| SAFETY_EMOJIS[(bytes[i] as usize) % SAFETY_EMOJIS.len()])
            .collect();
        let digits: Vec<String> = (0..6)
            .map(|i| {
                let off = 6 + i * 2;
                let v = u16::from_be_bytes([bytes[off], bytes[off + 1]]) % 10000;
                format!("{v:04}")
            })
            .collect();
        format!("{}  {}", emojis.join(" "), digits.join(" "))
    }

    pub fn verify_signature(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let vk = VerifyingKey::from_bytes(&self.ed25519_pub)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let sig_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeys {
    seed: [u8; 32],
    #[zeroize(skip)]
    signing: SigningKey,
    #[zeroize(skip)]
    x25519_secret: X25519StaticSecret,
    storage_master_key: [u8; 32],
}

impl std::fmt::Debug for IdentityKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeys")
            .field("fingerprint", &self.public_identity().fingerprint())
            .finish_non_exhaustive()
    }
}

impl IdentityKeys {
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| CryptoError::Rng(e.to_string()))?;
        Ok(Self::from_seed(seed))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let ed_bytes = blake3::derive_key("silencecord-ed25519-identity-v1", &seed);
        let x_bytes = blake3::derive_key("silencecord-x25519-identity-v1", &seed);
        let storage_master_key = blake3::derive_key("silencecord-storage-master-v1", &seed);

        let signing = SigningKey::from_bytes(&ed_bytes);
        let x25519_secret = X25519StaticSecret::from(x_bytes);

        Self {
            seed,
            signing,
            x25519_secret,
            storage_master_key,
        }
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_identity(&self) -> PublicIdentity {
        let ed25519_pub = self.signing.verifying_key().to_bytes();
        let x25519_pub = X25519PublicKey::from(&self.x25519_secret).to_bytes();
        PublicIdentity {
            ed25519_pub,
            x25519_pub,
        }
    }

    pub fn x25519_secret(&self) -> &X25519StaticSecret {
        &self.x25519_secret
    }

    pub fn storage_master_key(&self) -> &[u8; 32] {
        &self.storage_master_key
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing.sign(message).to_bytes().to_vec()
    }

    pub fn mls_signature_key_bytes(&self) -> [u8; 32] {
        blake3::derive_key("silencecord-mls-ed25519-v1", &self.seed)
    }

    pub fn derive_mailbox_seed(&self) -> [u8; 32] {
        blake3::derive_key("silencecord-personal-mailbox-v1", &self.seed)
    }
}

/// Manages persistent storage of the root identity seed.
/// Uses the OS keychain when enabled and falls back cleanly to a `0600` file in `data_dir`
/// for headless tests or isolated `--data-dir` development profiles.
pub struct KeychainStore {
    service: String,
    account: String,
    fallback_path: PathBuf,
    prefer_file: bool,
}

impl KeychainStore {
    pub fn new(data_dir: &Path, account: &str, prefer_file: bool) -> Self {
        Self {
            service: "io.silencecord.client".to_string(),
            account: account.to_string(),
            fallback_path: data_dir.join("identity.seed"),
            prefer_file,
        }
    }

    pub fn load_or_create(&self) -> Result<IdentityKeys> {
        if let Some(seed) = self.load_seed()? {
            return Ok(IdentityKeys::from_seed(seed));
        }
        let keys = IdentityKeys::generate()?;
        self.save_seed(keys.seed())?;
        Ok(keys)
    }

    pub fn load_seed(&self) -> Result<Option<[u8; 32]>> {
        if !self.prefer_file {
            if let Ok(entry) = keyring::Entry::new(&self.service, &self.account) {
                if let Ok(hex_seed) = entry.get_password() {
                    if let Ok(raw) = hex::decode(hex_seed.trim()) {
                        if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                            return Ok(Some(arr));
                        }
                    }
                }
            }
        }
        if self.fallback_path.exists() {
            let content = fs::read_to_string(&self.fallback_path)?;
            let raw = hex::decode(content.trim())
                .map_err(|e| CryptoError::Storage(format!("corrupt identity seed: {e}")))?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| CryptoError::Storage("identity seed must be 32 bytes".into()))?;
            return Ok(Some(arr));
        }
        Ok(None)
    }

    pub fn save_seed(&self, seed: &[u8; 32]) -> Result<()> {
        let mut encoded = hex::encode(seed);
        let mut stored_in_keychain = false;
        if !self.prefer_file {
            if let Ok(entry) = keyring::Entry::new(&self.service, &self.account) {
                if entry.set_password(&encoded).is_ok() {
                    stored_in_keychain = true;
                }
            }
        }
        if !stored_in_keychain {
            if let Some(parent) = self.fallback_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&self.fallback_path, &encoded)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o600);
                let _ = fs::set_permissions(&self.fallback_path, perms);
            }
        }
        encoded.zeroize();
        Ok(())
    }
}
