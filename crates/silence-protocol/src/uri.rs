use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use silence_crypto::PublicIdentity;

use crate::{ProtocolError, Result};

pub const CONTACT_PREFIX: &str = "silence://add/";
pub const INVITE_PREFIX: &str = "silence://invite/";

/// Shareable personal contact link (never contains private keys).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactLink {
    pub pub_identity: PublicIdentity,
    pub onion_addr: String,
    pub display_handle: Option<String>,
}

/// Shareable custom group invite link.
/// Deliberately contains NO group encryption keys — only a revocable/expiring token
/// verified by the inviter before issuing an MLS Welcome.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteLink {
    pub group_id: [u8; 32],
    pub group_name: String,
    pub inviter_onion: String,
    pub inviter_pubkey: [u8; 32],
    pub inviter_x25519: [u8; 32],
    pub invite_token: [u8; 16],
    pub expires_at_ms: Option<u64>,
    pub max_uses: Option<u32>,
}

pub fn encode_contact_uri(link: &ContactLink) -> Result<String> {
    let packed = crate::pack_payload(link)?;
    Ok(format!("{CONTACT_PREFIX}{}", URL_SAFE_NO_PAD.encode(packed)))
}

pub fn decode_contact_uri(uri: &str) -> Result<ContactLink> {
    let trimmed = uri.trim();
    let encoded = trimmed
        .strip_prefix(CONTACT_PREFIX)
        .ok_or_else(|| ProtocolError::InvalidUri("expected silence://add/ prefix".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| ProtocolError::InvalidUri(format!("base64 error: {e}")))?;
    crate::unpack_payload(&bytes)
}

pub fn encode_invite_uri(link: &InviteLink) -> Result<String> {
    let packed = crate::pack_payload(link)?;
    Ok(format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(packed)))
}

pub fn decode_invite_uri(uri: &str) -> Result<InviteLink> {
    let trimmed = uri.trim();
    let encoded = trimmed
        .strip_prefix(INVITE_PREFIX)
        .ok_or_else(|| ProtocolError::InvalidUri("expected silence://invite/ prefix".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| ProtocolError::InvalidUri(format!("base64 error: {e}")))?;
    crate::unpack_payload(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dag::{order_dag_messages, HybridLogicalClock};
    use crate::types::{ChatContent, DagMessage, DiscordProfile, DiscoveryCard};
    use silence_crypto::IdentityKeys;

    #[test]
    fn contact_and_invite_uri_roundtrip() {
        let id = IdentityKeys::generate().unwrap().public_identity();
        let cl = ContactLink {
            pub_identity: id.clone(),
            onion_addr: "abc123.onion:9443".into(),
            display_handle: Some("alice".into()),
        };
        let uri = encode_contact_uri(&cl).unwrap();
        assert!(uri.starts_with(CONTACT_PREFIX));
        let parsed = decode_contact_uri(&uri).unwrap();
        assert_eq!(parsed.pub_identity, id);
        assert_eq!(parsed.onion_addr, "abc123.onion:9443");

        let il = InviteLink {
            group_id: [9u8; 32],
            group_name: "Weekend Squad".into(),
            inviter_onion: "xyz.onion:9443".into(),
            inviter_pubkey: id.ed25519_pub,
            inviter_x25519: id.x25519_pub,
            invite_token: [5u8; 16],
            expires_at_ms: Some(999_999),
            max_uses: Some(5),
        };
        let iuri = encode_invite_uri(&il).unwrap();
        let parsed_i = decode_invite_uri(&iuri).unwrap();
        assert_eq!(parsed_i.group_name, "Weekend Squad");
        assert_eq!(parsed_i.invite_token, [5u8; 16]);
    }

    #[test]
    fn discovery_card_signature_and_tamper() {
        let keys = IdentityKeys::generate().unwrap();
        let card = DiscoveryCard::create_signed(
            &keys,
            Some(DiscordProfile {
                discord_id: "12345".into(),
                username: "alice".into(),
                global_name: Some("Alice".into()),
                avatar_hash: None,
            }),
            "alice.onion:9443".into(),
            vec![1, 2, 3, 4],
            1000,
        )
        .unwrap();
        card.verify().unwrap();

        let mut tampered = card.clone();
        tampered.onion_addr = "evil.onion:9443".into();
        assert!(tampered.verify().is_err());

        assert_eq!(
            DiscoveryCard::handle_lookup_key("@Alice"),
            DiscoveryCard::handle_lookup_key("alice")
        );
    }

    #[test]
    fn causal_dag_deterministic_ordering() {
        let mut hlc = HybridLogicalClock::new(100);
        let (t1, c1) = hlc.tick_local(100);
        let m1 = DagMessage::new(
            [1u8; 32],
            [2u8; 32],
            t1,
            c1,
            vec![],
            ChatContent::Text {
                body: "first".into(),
                reply_to: None,
                embeds: vec![],
                attachments: vec![],
            },
        )
        .unwrap();
        let (t2, c2) = hlc.tick_local(100);
        let m2 = DagMessage::new(
            [1u8; 32],
            [3u8; 32],
            t2,
            c2,
            vec![m1.msg_id],
            ChatContent::Text {
                body: "second".into(),
                reply_to: None,
                embeds: vec![],
                attachments: vec![],
            },
        )
        .unwrap();
        let ordered = order_dag_messages(&[m2.clone(), m1.clone()]);
        assert_eq!(ordered[0].msg_id, m1.msg_id);
        assert_eq!(ordered[1].msg_id, m2.msg_id);
    }
}
