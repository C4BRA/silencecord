use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use silence_crypto::IdentityKeys;
use silence_net::{BlindRelayClient, LocalTcpTransport, SilenceNode, Transport};
use silence_protocol::{ChatContent, DiscordGuildInfo, DiscordProfile, PresenceStatus};
use silence_storage::EncryptedStore;
use silencecord_bot::{LedgerServer, LedgerServerConfig, MockGuildBackend};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("silencecord-ledger-e2e-{tag}-{nanos}"))
}

async fn spawn_node(
    name: &str,
    discord_id: &str,
    ledger_addr: &str,
) -> (Arc<SilenceNode>, std::path::PathBuf) {
    let dir = temp_dir(name);
    let keys = IdentityKeys::generate().unwrap();
    let store = EncryptedStore::open(&dir, *keys.storage_master_key()).unwrap();
    let transport: Arc<dyn Transport> = Arc::new(LocalTcpTransport::bind(0).await.unwrap());
    let relay = BlindRelayClient::new(vec![], None);
    let profile = DiscordProfile {
        discord_id: discord_id.into(),
        username: name.into(),
        global_name: Some(name.to_uppercase()),
        avatar_hash: None,
    };
    let node = SilenceNode::start(keys, store, transport, relay, Some(profile))
        .await
        .unwrap();
    node.set_ledger_addr(ledger_addr.to_string()).await.unwrap();
    (node, dir)
}

async fn wait_for<F, Fut>(label: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if cond().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn guild_scoped_ledger_isolation_discoverability_handshake_and_presence() {
    let bot_dir = temp_dir("bot");
    let backend = Arc::new(MockGuildBackend::new());
    backend
        .add_guild(DiscordGuildInfo {
            id: "guild_a".into(),
            name: "Alpha Server".into(),
            icon_hash: None,
        })
        .await;
    backend
        .add_guild(DiscordGuildInfo {
            id: "guild_b".into(),
            name: "Beta Server".into(),
            icon_hash: None,
        })
        .await;

    // Alice & Bob share Guild A; Charlie is exclusively in Guild B.
    backend.set_membership("guild_a", "uid_alice").await;
    backend.set_membership("guild_a", "uid_bob").await;
    backend.set_membership("guild_b", "uid_charlie").await;

    let server = LedgerServer::new(
        LedgerServerConfig {
            data_dir: bot_dir.clone(),
            official_guild_id: Some("guild_a".into()),
            official_server_invite: Some("https://discord.gg/silencecord-test".into()),
            bot_invite_url: None,
            dev_mock_guild: true,
        },
        backend,
    )
    .unwrap();
    let bound = server.serve_tcp(0).await.unwrap();
    let ledger_addr = bound.to_string();

    let (alice, dir_a) = spawn_node("alice", "uid_alice", &ledger_addr).await;
    let (bob, dir_b) = spawn_node("bob", "uid_bob", &ledger_addr).await;
    let (charlie, dir_c) = spawn_node("charlie", "uid_charlie", &ledger_addr).await;

    alice
        .dev_register_with_mock_ledger(
            &ledger_addr,
            "uid_alice",
            "alice",
            Some("ALICE".into()),
            vec!["guild_a".into()],
        )
        .await
        .unwrap();
    bob
        .dev_register_with_mock_ledger(
            &ledger_addr,
            "uid_bob",
            "bob",
            Some("BOB".into()),
            vec!["guild_a".into()],
        )
        .await
        .unwrap();
    charlie
        .dev_register_with_mock_ledger(
            &ledger_addr,
            "uid_charlie",
            "charlie",
            Some("CHARLIE".into()),
            vec!["guild_b".into()],
        )
        .await
        .unwrap();

    // 1. Strict guild-scoped isolation
    let alice_dirs = alice.refresh_ledger_directory().await.unwrap();
    assert_eq!(alice_dirs.len(), 1);
    assert_eq!(alice_dirs[0].guild_id, "guild_a");
    let alice_seen_ids: Vec<&str> = alice_dirs[0]
        .members
        .iter()
        .map(|m| m.discord_id.as_str())
        .collect();
    assert!(alice_seen_ids.contains(&"uid_alice"));
    assert!(alice_seen_ids.contains(&"uid_bob"));
    assert!(!alice_seen_ids.contains(&"uid_charlie"));

    let charlie_dirs = charlie.refresh_ledger_directory().await.unwrap();
    assert_eq!(charlie_dirs.len(), 1);
    assert_eq!(charlie_dirs[0].guild_id, "guild_b");
    let charlie_seen_ids: Vec<&str> = charlie_dirs[0]
        .members
        .iter()
        .map(|m| m.discord_id.as_str())
        .collect();
    assert_eq!(charlie_seen_ids, vec!["uid_charlie"]);

    // 2. Post-Handshake-Only toggle immediately removes Bob from Alice's phonebook
    bob.update_profile_settings(false, false, vec![ledger_addr.clone()], vec![], String::new())
        .await
        .unwrap();
    let alice_dirs_after_opt_out = alice.refresh_ledger_directory().await.unwrap();
    assert!(alice_dirs_after_opt_out[0]
        .members
        .iter()
        .all(|m| m.discord_id != "uid_bob"));

    // 3. Re-enable discoverability, 1-click handshake from ledger DiscoveryCard, DM exchange
    bob.update_profile_settings(true, false, vec![ledger_addr.clone()], vec![], String::new())
        .await
        .unwrap();
    let alice_dirs_again = alice.refresh_ledger_directory().await.unwrap();
    let bob_card = alice_dirs_again[0]
        .members
        .iter()
        .find(|m| m.discord_id == "uid_bob")
        .expect("bob should be discoverable again")
        .card
        .clone();

    alice
        .start_handshake_from_card(bob_card, "Hey Bob from Alpha Server!")
        .await
        .unwrap();
    wait_for("bob receives ledger handshake request", || async {
        !bob.list_requests().await.unwrap().is_empty()
    })
    .await;
    let bob_reqs = bob.list_requests().await.unwrap();
    assert_eq!(bob_reqs.len(), 1);
    let dm_gid = bob.accept_handshake(&bob_reqs[0].request_id).await.unwrap();
    wait_for("alice receives accepted DM group", || async {
        alice.get_group(&dm_gid).await.unwrap().is_some()
    })
    .await;

    alice
        .send_text_message(&dm_gid, "hello via ledger handshake!", None, false)
        .await
        .unwrap();
    wait_for("bob receives ledger DM message", || async {
        bob.list_ordered_messages(&dm_gid).await.unwrap().iter().any(|m| {
            matches!(
                &m.msg.content,
                ChatContent::Text { body, .. } if body == "hello via ledger handshake!"
            )
        })
    })
    .await;
    let bob_msgs = bob.list_ordered_messages(&dm_gid).await.unwrap();
    assert!(bob_msgs.iter().any(|m| matches!(
        &m.msg.content,
        ChatContent::Text { body, .. } if body == "hello via ledger handshake!"
    )));

    // 4. Direct authenticated P2P presence reports Online
    alice.ping_all_contacts().await.unwrap();
    let bob_pk = bob.public_identity().await.ed25519_pub;
    let presence = alice.peer_presence_map().await;
    assert_eq!(presence.get(&bob_pk).map(|p| p.status), Some(PresenceStatus::Online));

    // 5. Bob toggles Appear Offline -> Alice sees Offline
    bob.update_profile_settings(true, true, vec![ledger_addr.clone()], vec![], String::new())
        .await
        .unwrap();
    alice.ping_all_contacts().await.unwrap();
    let presence_after = alice.peer_presence_map().await;
    assert_eq!(
        presence_after.get(&bob_pk).map(|p| p.status),
        Some(PresenceStatus::Offline)
    );

    let _ = std::fs::remove_dir_all(&bot_dir);
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}

#[tokio::test]
async fn federated_two_bot_multi_ledger_merges_and_isolates_phonebooks() {
    let bot1_dir = temp_dir("bot-official");
    let backend1 = Arc::new(MockGuildBackend::new());
    backend1
        .add_guild(DiscordGuildInfo {
            id: "guild_official".into(),
            name: "Official SilenceCord".into(),
            icon_hash: None,
        })
        .await;
    backend1.set_membership("guild_official", "uid_alice").await;
    backend1.set_membership("guild_official", "uid_bob").await;

    let bot1 = LedgerServer::new(
        LedgerServerConfig {
            data_dir: bot1_dir.clone(),
            official_guild_id: Some("guild_official".into()),
            official_server_invite: Some("https://discord.gg/official".into()),
            bot_invite_url: None,
            dev_mock_guild: true,
        },
        backend1,
    )
    .unwrap();
    let addr1 = bot1.serve_tcp(0).await.unwrap().to_string();

    let bot2_dir = temp_dir("bot-community");
    let backend2 = Arc::new(MockGuildBackend::new());
    backend2
        .add_guild(DiscordGuildInfo {
            id: "guild_community".into(),
            name: "Community Squad".into(),
            icon_hash: None,
        })
        .await;
    backend2.set_membership("guild_community", "uid_alice").await;
    backend2
        .set_membership("guild_community", "uid_charlie")
        .await;

    let bot2 = LedgerServer::new(
        LedgerServerConfig {
            data_dir: bot2_dir.clone(),
            official_guild_id: None,
            official_server_invite: None,
            bot_invite_url: None,
            dev_mock_guild: true,
        },
        backend2,
    )
    .unwrap();
    let addr2 = bot2.serve_tcp(0).await.unwrap().to_string();

    let (alice, dir_a) = spawn_node("alice2", "uid_alice", &addr1).await;
    let (bob, dir_b) = spawn_node("bob2", "uid_bob", &addr1).await;
    let (charlie, dir_c) = spawn_node("charlie2", "uid_charlie", &addr2).await;

    alice
        .set_ledger_addrs(vec![addr1.clone(), addr2.clone()])
        .await
        .unwrap();

    alice
        .dev_register_with_mock_ledger(
            &addr1,
            "uid_alice",
            "alice2",
            Some("ALICE2".into()),
            vec!["guild_official".into()],
        )
        .await
        .unwrap();
    alice
        .dev_register_with_mock_ledger(
            &addr2,
            "uid_alice",
            "alice2",
            Some("ALICE2".into()),
            vec!["guild_community".into()],
        )
        .await
        .unwrap();
    bob.dev_register_with_mock_ledger(
        &addr1,
        "uid_bob",
        "bob2",
        Some("BOB2".into()),
        vec!["guild_official".into()],
    )
    .await
    .unwrap();
    charlie
        .dev_register_with_mock_ledger(
            &addr2,
            "uid_charlie",
            "charlie2",
            Some("CHARLIE2".into()),
            vec!["guild_community".into()],
        )
        .await
        .unwrap();

    // Alice merges phonebooks from BOTH bots.
    let alice_dirs = alice.refresh_ledger_directory().await.unwrap();
    assert_eq!(alice_dirs.len(), 2);
    assert_eq!(alice_dirs[0].guild_id, "guild_community");
    assert_eq!(alice_dirs[1].guild_id, "guild_official");
    let comm_ids: Vec<&str> = alice_dirs[0]
        .members
        .iter()
        .map(|m| m.discord_id.as_str())
        .collect();
    assert!(comm_ids.contains(&"uid_alice") && comm_ids.contains(&"uid_charlie"));
    let off_ids: Vec<&str> = alice_dirs[1]
        .members
        .iter()
        .map(|m| m.discord_id.as_str())
        .collect();
    assert!(off_ids.contains(&"uid_alice") && off_ids.contains(&"uid_bob"));

    // Bob only sees Official; Charlie only sees Community.
    let bob_dirs = bob.refresh_ledger_directory().await.unwrap();
    assert_eq!(bob_dirs.len(), 1);
    assert_eq!(bob_dirs[0].guild_id, "guild_official");
    let charlie_dirs = charlie.refresh_ledger_directory().await.unwrap();
    assert_eq!(charlie_dirs.len(), 1);
    assert_eq!(charlie_dirs[0].guild_id, "guild_community");

    // Opting out updates BOTH ledger bots simultaneously.
    alice
        .update_profile_settings(
            false,
            false,
            vec![addr1.clone(), addr2.clone()],
            vec![],
            String::new(),
        )
        .await
        .unwrap();
    let bob_after = bob.refresh_ledger_directory().await.unwrap();
    assert!(bob_after[0].members.iter().all(|m| m.discord_id != "uid_alice"));
    let charlie_after = charlie.refresh_ledger_directory().await.unwrap();
    assert!(charlie_after[0]
        .members
        .iter()
        .all(|m| m.discord_id != "uid_alice"));

    let _ = std::fs::remove_dir_all(&bot1_dir);
    let _ = std::fs::remove_dir_all(&bot2_dir);
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}
