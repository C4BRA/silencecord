use std::path::PathBuf;
use std::time::Duration;

use silence_protocol::{ChatContent, PresenceStatus};
use silencecord_qa::{temp_dir, DummySwarm, SwarmTransport};

struct TempCleanup(PathBuf);

impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Live end-to-end test over the REAL Tor network using 3 dummy Discord accounts
/// (`@tor_alice`, `@tor_bob`, `@tor_charlie`) and a real Tor v3 `.onion:9444` ledger bot.
///
/// Marked `#[ignore]` so regular `cargo test --workspace` stays fast & offline-friendly.
/// Run explicitly with:
///   `cargo test -p silencecord-qa --test live_tor_dummy_swarm -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn test_live_tor_dummy_accounts_1on1_and_group_chat() {
    let root = temp_dir("live-tor-swarm");
    let _cleanup = TempCleanup(root.clone());
    println!("Bootstrapping live Tor ledger + 3 dummy Discord accounts in {}…", root.display());

    let swarm = DummySwarm::start(
        root.clone(),
        SwarmTransport::EmbeddedTor,
        "g_tor_qa",
        "Tor QA Guild",
        &["tor_alice", "tor_bob", "tor_charlie"],
    )
    .await
    .expect("DummySwarm EmbeddedTor start");

    println!("Ledger .onion ready: {}", swarm.ledger_addr);
    for p in &swarm.peers {
        println!("  @{} -> {}", p.account.username, p.my_address);
    }

    let alice = swarm.peer("tor_alice").unwrap();
    let bob = swarm.peer("tor_bob").unwrap();
    let charlie = swarm.peer("tor_charlie").unwrap();

    // 1. Tor ledger phonebook discovery.
    let dirs = alice.node.refresh_ledger_directory().await.unwrap();
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0].members.len(), 3);
    println!("[1/4] Tor ledger phonebook verified (3 members discovered)");
    let bob_card = dirs[0]
        .members
        .iter()
        .find(|m| m.discord_id == bob.account.discord_id)
        .unwrap()
        .card
        .clone();

    // 2. 1-to-1 E2EE handshake & DM over real Tor v3 .onion circuits.
    alice
        .node
        .start_handshake_from_card(bob_card, "Hello over live Tor!")
        .await
        .unwrap();
    let bob_req_id = wait_for_req(&bob.node, Duration::from_secs(90)).await;
    let dm_gid = bob.node.accept_handshake(&bob_req_id).await.unwrap();
    wait_for_group(&alice.node, &dm_gid, 2, Duration::from_secs(90)).await;

    alice
        .node
        .send_text_message(&dm_gid, "tor-e2ee-dm-check", None, false)
        .await
        .unwrap();
    wait_for_msg(&bob.node, &dm_gid, "tor-e2ee-dm-check", Duration::from_secs(90)).await;
    println!("[2/4] 1-to-1 Tor DM verified");

    // 3. Tor presence ping.
    alice.node.ping_all_contacts().await.unwrap();
    let bob_pk = bob.node.public_identity().await.ed25519_pub;
    let presence = alice.node.peer_presence_map().await;
    assert_eq!(presence.get(&bob_pk).map(|p| p.status), Some(PresenceStatus::Online));
    println!("[3/4] Tor presence verified (bob Online)");

    // 4. 3-way MLS encrypted group over real Tor (sequential joins avoid concurrent epoch races).
    let gid = alice.node.create_group("Tor Squad", None, &[]).await.unwrap();
    let invite_uri = alice.node.create_invite_link(&gid, None, Some(5)).await.unwrap();
    bob.node.join_group_by_invite_uri(&invite_uri).await.unwrap();
    wait_for_group(&bob.node, &gid, 2, Duration::from_secs(90)).await;
    wait_for_group(&alice.node, &gid, 2, Duration::from_secs(90)).await;

    charlie.node.join_group_by_invite_uri(&invite_uri).await.unwrap();
    wait_for_group(&charlie.node, &gid, 3, Duration::from_secs(90)).await;
    wait_for_group(&alice.node, &gid, 3, Duration::from_secs(90)).await;

    alice
        .node
        .send_text_message(&gid, "tor-3way-mls-ok", None, false)
        .await
        .unwrap();
    wait_for_msg(&bob.node, &gid, "tor-3way-mls-ok", Duration::from_secs(90)).await;
    wait_for_msg(&charlie.node, &gid, "tor-3way-mls-ok", Duration::from_secs(90)).await;
    println!("[4/4] 3-way Tor MLS group verified");
}

async fn wait_for_req(node: &silence_net::SilenceNode, timeout: Duration) -> [u8; 16] {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(reqs) = node.list_requests().await {
            if let Some(r) = reqs.first() {
                return r.request_id;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for handshake request over Tor");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_for_group(
    node: &silence_net::SilenceNode,
    gid: &[u8; 32],
    min_members: usize,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(Some(g)) = node.get_group(gid).await {
            if g.members.len() >= min_members {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for group {} to reach >= {min_members} members over Tor",
            hex::encode(&gid[..4])
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_for_msg(
    node: &silence_net::SilenceNode,
    gid: &[u8; 32],
    needle: &str,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(msgs) = node.list_ordered_messages(gid).await {
            if msgs.iter().any(|m| {
                matches!(m.msg.content.unwrap_inner(), ChatContent::Text { body, .. } if body.contains(needle))
            }) {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for message {needle:?} over Tor"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
