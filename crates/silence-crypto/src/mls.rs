use std::collections::HashMap;

use openmls::prelude::tls_codec::{
    Deserialize as TlsDeserializeTrait, Serialize as TlsSerializeTrait,
};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{types::SignatureScheme, OpenMlsProvider};
use serde::{Deserialize, Serialize};

use crate::{CryptoError, IdentityKeys, Result};

pub const SILENCE_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Custom OpenMLS provider pairing RustCrypto with serializable MemoryStorage
/// so all MLS ratchet trees, keys, and epochs can be persisted AEAD-encrypted in SQLite.
#[derive(Default)]
pub struct SilenceMlsProvider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl SilenceMlsProvider {
    pub fn export_storage(&self) -> Result<Vec<u8>> {
        let map = self
            .storage
            .values
            .read()
            .map_err(|_| CryptoError::Storage("MLS storage lock poisoned".into()))?;
        let mut out = Vec::new();
        out.extend_from_slice(&(map.len() as u64).to_le_bytes());
        for (k, v) in map.iter() {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(&(v.len() as u32).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(v);
        }
        Ok(out)
    }

    pub fn import_storage(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(CryptoError::Storage("corrupt MLS snapshot".into()));
        }
        let count = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
        let mut pos = 8usize;
        let mut map = HashMap::with_capacity(count.min(4096));
        for _ in 0..count {
            if pos + 8 > bytes.len() {
                return Err(CryptoError::Storage("truncated MLS snapshot header".into()));
            }
            let k_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let v_len = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
            if pos + k_len + v_len > bytes.len() {
                return Err(CryptoError::Storage("truncated MLS snapshot body".into()));
            }
            let k = bytes[pos..pos + k_len].to_vec();
            pos += k_len;
            let v = bytes[pos..pos + v_len].to_vec();
            pos += v_len;
            map.insert(k, v);
        }
        Ok(Self {
            crypto: RustCrypto::default(),
            storage: MemoryStorage {
                values: std::sync::RwLock::new(map),
            },
        })
    }
}

impl OpenMlsProvider for SilenceMlsProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AddMembersOutput {
    pub commit_bytes: Vec<u8>,
    pub welcome_bytes: Vec<u8>,
    pub new_epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinedGroupInfo {
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub member_identities: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub enum ProcessedMlsMessage {
    Application(Vec<u8>),
    CommitApplied { new_epoch: u64 },
    ProposalStored,
    RemovedFromGroup,
    IgnoredOwn,
}

pub struct MlsEngine {
    provider: SilenceMlsProvider,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    groups: HashMap<[u8; 32], MlsGroup>,
}

impl MlsEngine {
    /// Creates a brand new MLS engine whose identity credential matches the user's Ed25519
    /// public identity bytes, making MLS membership directly bound to `PublicIdentity`.
    pub fn new(identity: &IdentityKeys) -> Result<Self> {
        let provider = SilenceMlsProvider::default();
        let signer = Self::build_signer(identity)?;
        signer
            .store(provider.storage())
            .map_err(|e| CryptoError::Mls(format!("store signer: {e:?}")))?;

        let cred_bytes = identity.public_identity().ed25519_pub.to_vec();
        let credential = BasicCredential::new(cred_bytes);
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };

        Ok(Self {
            provider,
            signer,
            credential_with_key,
            groups: HashMap::new(),
        })
    }

    /// Restores MLS state (all groups, ratchets, key packages) from a previously exported snapshot.
    pub fn restore(
        identity: &IdentityKeys,
        snapshot: &[u8],
        known_group_ids: &[[u8; 32]],
    ) -> Result<Self> {
        let provider = SilenceMlsProvider::import_storage(snapshot)?;
        let signer = Self::build_signer(identity)?;
        let cred_bytes = identity.public_identity().ed25519_pub.to_vec();
        let credential = BasicCredential::new(cred_bytes);
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };

        let mut groups = HashMap::new();
        for gid in known_group_ids {
            let group_id = GroupId::from_slice(gid);
            if let Ok(Some(group)) = MlsGroup::load(provider.storage(), &group_id) {
                groups.insert(*gid, group);
            }
        }

        Ok(Self {
            provider,
            signer,
            credential_with_key,
            groups,
        })
    }

    fn build_signer(identity: &IdentityKeys) -> Result<SignatureKeyPair> {
        let priv_bytes = identity.mls_signature_key_bytes();
        let signing = ed25519_dalek::SigningKey::from_bytes(&priv_bytes);
        let pub_bytes = signing.verifying_key().to_bytes();
        Ok(SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            priv_bytes.to_vec(),
            pub_bytes.to_vec(),
        ))
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>> {
        self.provider.export_storage()
    }

    pub fn has_group(&self, group_id: &[u8; 32]) -> bool {
        self.groups.contains_key(group_id)
    }

    pub fn group_epoch(&self, group_id: &[u8; 32]) -> Result<u64> {
        let g = self.groups.get(group_id).ok_or(CryptoError::GroupNotFound)?;
        Ok(g.epoch().as_u64())
    }

    pub fn list_members(&self, group_id: &[u8; 32]) -> Result<Vec<Vec<u8>>> {
        let g = self.groups.get(group_id).ok_or(CryptoError::GroupNotFound)?;
        Ok(g.members()
            .map(|m| m.credential.serialized_content().to_vec())
            .collect())
    }

    /// Derives a rotating opaque mailbox identifier for the current group epoch.
    /// Blind relays only ever see this rotating ID (never the static group ID).
    pub fn derive_mailbox_id(&self, group_id: &[u8; 32]) -> Result<[u8; 32]> {
        let g = self.groups.get(group_id).ok_or(CryptoError::GroupNotFound)?;
        let secret = g
            .export_secret(
                self.provider.crypto(),
                "silencecord-mailbox-id-v1",
                group_id,
                32,
            )
            .map_err(|e| CryptoError::Mls(format!("export_secret: {e:?}")))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(secret.as_slice());
        Ok(out)
    }

    pub fn generate_key_package(&self) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .build(
                SILENCE_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| CryptoError::Mls(format!("build key package: {e:?}")))?;

        let kp_in = MlsMessageOut::from(bundle.key_package().clone());
        kp_in
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize key package: {e:?}")))
    }

    fn create_config() -> MlsGroupCreateConfig {
        MlsGroupCreateConfig::builder()
            .ciphersuite(SILENCE_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(16)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build()
    }

    fn join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .max_past_epochs(16)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build()
    }

    pub fn create_group(&mut self, group_id: [u8; 32]) -> Result<()> {
        let gid = GroupId::from_slice(&group_id);
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &Self::create_config(),
            gid,
            self.credential_with_key.clone(),
        )
        .map_err(|e| CryptoError::Mls(format!("create_group: {e:?}")))?;
        self.groups.insert(group_id, group);
        Ok(())
    }

    pub fn add_members(
        &mut self,
        group_id: &[u8; 32],
        raw_key_packages: &[Vec<u8>],
    ) -> Result<AddMembersOutput> {
        let mut parsed = Vec::with_capacity(raw_key_packages.len());
        for raw in raw_key_packages {
            let msg_in = MlsMessageIn::tls_deserialize_exact(raw)
                .map_err(|e| CryptoError::Mls(format!("deserialize key package: {e:?}")))?;
            let kp_in = match msg_in.extract() {
                MlsMessageBodyIn::KeyPackage(kp) => kp,
                _ => return Err(CryptoError::Mls("expected KeyPackage message".into())),
            };
            let kp = kp_in
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| CryptoError::Mls(format!("invalid key package: {e:?}")))?;
            parsed.push(kp);
        }

        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(CryptoError::GroupNotFound)?;
        let (commit_out, welcome_out, _group_info) = group
            .add_members(&self.provider, &self.signer, &parsed)
            .map_err(|e| CryptoError::Mls(format!("add_members: {e:?}")))?;

        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("merge_pending_commit: {e:?}")))?;

        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize commit: {e:?}")))?;
        let welcome_bytes = welcome_out
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize welcome: {e:?}")))?;

        Ok(AddMembersOutput {
            commit_bytes,
            welcome_bytes,
            new_epoch: group.epoch().as_u64(),
        })
    }

    pub fn join_from_welcome(&mut self, welcome_bytes: &[u8]) -> Result<JoinedGroupInfo> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize welcome: {e:?}")))?;
        let welcome = match msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(CryptoError::Mls("expected Welcome message".into())),
        };
        let staged =
            StagedWelcome::new_from_welcome(&self.provider, &Self::join_config(), welcome, None)
                .map_err(|e| CryptoError::Mls(format!("stage welcome: {e:?}")))?;
        let group = staged
            .into_group(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("into_group: {e:?}")))?;

        let gid_slice = group.group_id().as_slice();
        let group_id: [u8; 32] = gid_slice
            .try_into()
            .map_err(|_| CryptoError::Mls("group_id must be 32 bytes".into()))?;
        let epoch = group.epoch().as_u64();
        let member_identities = group
            .members()
            .map(|m| m.credential.serialized_content().to_vec())
            .collect();
        self.groups.insert(group_id, group);
        Ok(JoinedGroupInfo {
            group_id,
            epoch,
            member_identities,
        })
    }

    pub fn encrypt_application_message(
        &mut self,
        group_id: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(CryptoError::GroupNotFound)?;
        let out = group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|e| CryptoError::Mls(format!("create_message: {e:?}")))?;
        out.tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize app message: {e:?}")))
    }

    pub fn process_message(
        &mut self,
        group_id: &[u8; 32],
        mls_bytes: &[u8],
    ) -> Result<ProcessedMlsMessage> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(mls_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize mls message: {e:?}")))?;
        let proto_msg: ProtocolMessage = msg_in
            .try_into_protocol_message()
            .map_err(|e| CryptoError::Mls(format!("not a protocol message: {e:?}")))?;

        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(CryptoError::GroupNotFound)?;

        let processed = group
            .process_message(&self.provider, proto_msg)
            .map_err(|e| CryptoError::Mls(format!("process_message: {e:?}")))?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                Ok(ProcessedMlsMessage::Application(app.into_bytes()))
            }
            ProcessedMessageContent::ProposalMessage(prop) => {
                group
                    .store_pending_proposal(self.provider.storage(), *prop)
                    .map_err(|e| CryptoError::Mls(format!("store proposal: {e:?}")))?;
                Ok(ProcessedMlsMessage::ProposalStored)
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(prop) => {
                group
                    .store_pending_proposal(self.provider.storage(), *prop)
                    .map_err(|e| CryptoError::Mls(format!("store external proposal: {e:?}")))?;
                Ok(ProcessedMlsMessage::ProposalStored)
            }
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                let self_removed = staged_commit.self_removed();
                group
                    .merge_staged_commit(&self.provider, *staged_commit)
                    .map_err(|e| CryptoError::Mls(format!("merge_staged_commit: {e:?}")))?;
                if self_removed {
                    self.groups.remove(group_id);
                    Ok(ProcessedMlsMessage::RemovedFromGroup)
                } else {
                    Ok(ProcessedMlsMessage::CommitApplied {
                        new_epoch: group.epoch().as_u64(),
                    })
                }
            }
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => Ok(ProcessedMlsMessage::IgnoredOwn),
        }
    }

    pub fn remove_member(
        &mut self,
        group_id: &[u8; 32],
        member_identity: &[u8],
    ) -> Result<Vec<u8>> {
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(CryptoError::GroupNotFound)?;
        let leaf_idx = group
            .members()
            .find(|m| m.credential.serialized_content() == member_identity)
            .map(|m| m.index)
            .ok_or_else(|| CryptoError::Mls("member not found in group".into()))?;
        let (commit_out, _welcome, _group_info) = group
            .remove_members(&self.provider, &self.signer, &[leaf_idx])
            .map_err(|e| CryptoError::Mls(format!("remove_members: {e:?}")))?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("merge_pending_commit: {e:?}")))?;
        commit_out
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize remove commit: {e:?}")))
    }

    /// Performs a Post-Compromise Security (PCS) leaf key rotation commit.
    pub fn self_update(&mut self, group_id: &[u8; 32]) -> Result<Vec<u8>> {
        let group = self
            .groups
            .get_mut(group_id)
            .ok_or(CryptoError::GroupNotFound)?;
        let bundle = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(|e| CryptoError::Mls(format!("self_update: {e:?}")))?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("merge_pending_commit: {e:?}")))?;
        bundle
            .into_commit()
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize self_update commit: {e:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed::{open_sealed, seal_to_recipient};
    use crate::streaming::{encrypt_bytes, DecryptingReader, DEFAULT_CHUNK_SIZE};
    use std::io::{Cursor, Read, Seek, SeekFrom};

    #[test]
    fn safety_number_is_symmetric() {
        let alice = IdentityKeys::generate().unwrap().public_identity();
        let bob = IdentityKeys::generate().unwrap().public_identity();
        assert_eq!(alice.safety_number(&bob), bob.safety_number(&alice));
        assert_ne!(alice.fingerprint(), bob.fingerprint());
    }

    #[test]
    fn sealed_sender_padding_and_tamper() {
        let bob = IdentityKeys::generate().unwrap();
        let msg = b"hello blind relay";
        let sealed = seal_to_recipient(&bob.public_identity().x25519_pub, msg).unwrap();
        assert_eq!(sealed.len(), 32 + 24 + 256 + 16);
        let opened = open_sealed(bob.x25519_secret(), &sealed).unwrap();
        assert_eq!(opened, msg);

        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert!(open_sealed(bob.x25519_secret(), &tampered).is_err());
    }

    #[test]
    fn scmf_streaming_encrypt_seek_and_tamper() {
        let key = [42u8; 32];
        let mut data = Vec::new();
        for i in 0..200_000u32 {
            data.push((i % 251) as u8);
        }
        let (ct, summary) = encrypt_bytes(&data, &key, DEFAULT_CHUNK_SIZE).unwrap();
        assert_eq!(summary.plaintext_len, data.len() as u64);

        let mut reader = DecryptingReader::new(Cursor::new(&ct), &key).unwrap();
        reader.seek(SeekFrom::Start(131_000)).unwrap();
        let mut slice = vec![0u8; 256];
        reader.read_exact(&mut slice).unwrap();
        assert_eq!(&slice[..], &data[131_000..131_256]);

        let full = DecryptingReader::new(Cursor::new(&ct), &key)
            .unwrap()
            .read_all()
            .unwrap();
        assert_eq!(full, data);

        let mut bad = ct.clone();
        let mid = bad.len() - 10;
        bad[mid] ^= 0xAA;
        let err = DecryptingReader::new(Cursor::new(&bad), &key)
            .unwrap()
            .read_all();
        assert!(err.is_err());
    }

    #[test]
    fn mls_four_party_lifecycle_and_snapshot_restore() {
        let alice_id = IdentityKeys::generate().unwrap();
        let bob_id = IdentityKeys::generate().unwrap();
        let charlie_id = IdentityKeys::generate().unwrap();
        let dave_id = IdentityKeys::generate().unwrap();

        let mut alice = MlsEngine::new(&alice_id).unwrap();
        let mut bob = MlsEngine::new(&bob_id).unwrap();
        let mut charlie = MlsEngine::new(&charlie_id).unwrap();
        let mut dave = MlsEngine::new(&dave_id).unwrap();

        let gid = [7u8; 32];
        alice.create_group(gid).unwrap();
        assert_eq!(alice.group_epoch(&gid).unwrap(), 0);

        let kp_bob = bob.generate_key_package().unwrap();
        let kp_charlie = charlie.generate_key_package().unwrap();
        let add1 = alice.add_members(&gid, &[kp_bob, kp_charlie]).unwrap();
        assert_eq!(add1.new_epoch, 1);

        bob.join_from_welcome(&add1.welcome_bytes).unwrap();
        charlie.join_from_welcome(&add1.welcome_bytes).unwrap();

        assert_eq!(
            alice.derive_mailbox_id(&gid).unwrap(),
            bob.derive_mailbox_id(&gid).unwrap()
        );

        let ct = bob
            .encrypt_application_message(&gid, b"secret group hello")
            .unwrap();
        match alice.process_message(&gid, &ct).unwrap() {
            ProcessedMlsMessage::Application(p) => assert_eq!(p, b"secret group hello"),
            _ => panic!("expected application message"),
        }
        match charlie.process_message(&gid, &ct).unwrap() {
            ProcessedMlsMessage::Application(p) => assert_eq!(p, b"secret group hello"),
            _ => panic!("expected application message"),
        }

        let snap = alice.export_snapshot().unwrap();
        let mut alice_restored = MlsEngine::restore(&alice_id, &snap, &[gid]).unwrap();

        let kp_dave = dave.generate_key_package().unwrap();
        let add2 = alice_restored.add_members(&gid, &[kp_dave]).unwrap();
        assert_eq!(add2.new_epoch, 2);
        bob.process_message(&gid, &add2.commit_bytes).unwrap();
        charlie.process_message(&gid, &add2.commit_bytes).unwrap();
        dave.join_from_welcome(&add2.welcome_bytes).unwrap();

        let rem_commit = alice_restored
            .remove_member(&gid, &charlie_id.public_identity().ed25519_pub)
            .unwrap();
        bob.process_message(&gid, &rem_commit).unwrap();
        dave.process_message(&gid, &rem_commit).unwrap();
        match charlie.process_message(&gid, &rem_commit).unwrap() {
            ProcessedMlsMessage::RemovedFromGroup => {}
            _ => panic!("charlie should be removed"),
        }
        assert!(!charlie.has_group(&gid));

        let post_rem_ct = dave
            .encrypt_application_message(&gid, b"after removal")
            .unwrap();
        match alice_restored.process_message(&gid, &post_rem_ct).unwrap() {
            ProcessedMlsMessage::Application(p) => assert_eq!(p, b"after removal"),
            _ => panic!("expected app msg"),
        }
        assert!(charlie.process_message(&gid, &post_rem_ct).is_err());

        let upd = bob.self_update(&gid).unwrap();
        alice_restored.process_message(&gid, &upd).unwrap();
        dave.process_message(&gid, &upd).unwrap();
        assert_eq!(bob.group_epoch(&gid).unwrap(), 4);
    }
}
