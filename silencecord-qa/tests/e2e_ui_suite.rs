use std::sync::Arc;
use std::time::Duration;

use iced::Size;
use silence_protocol::ChatContent;
use silence_storage::{RequestDirection, RequestStatus};
use silencecord_bot::{GuildBackend, LedgerServer, LedgerServerConfig, MockGuildBackend};
use silencecord_client::state::{
    ActiveTab, DisappearingPreset, LedgerOption, Message, Modal, Screen, UpdateStage,
};
use silencecord_qa::media_fixtures;
use silencecord_qa::{
    make_test_config, temp_dir, AppDriver, DummyAccount, DummyDiscordServer, MockUpdateMode,
    MockUpdateServer, TestPlatform,
};

const DESKTOP: Size = Size::new(1240.0, 800.0);

async fn login_driver(
    tag: &str,
    data_dir: std::path::PathBuf,
    discord: &DummyDiscordServer,
    account: &DummyAccount,
    ledger_addrs: Vec<String>,
) -> AppDriver {
    let platform = TestPlatform::new();
    platform.set_dummy_oauth(discord.endpoints(), &account.username);
    let mut cfg = make_test_config(data_dir, Arc::clone(&platform), ledger_addrs);
    cfg.env_client_id = Some(format!("client-{tag}"));
    let mut driver = AppDriver::boot(cfg, platform, DESKTOP).await.unwrap();
    assert_eq!(driver.app.screen, Screen::Login);
    driver.click_text("Continue with Discord").await.unwrap();
    driver
        .wait_for_node_ready(Duration::from_secs(10))
        .await
        .unwrap();
    driver
        .wait_until(Duration::from_secs(10), "main screen", |d| {
            d.app.screen == Screen::Main
        })
        .await
        .unwrap();
    driver.tick().await.unwrap();
    driver
}

#[tokio::test]
async fn test_01_mandatory_updater_ui_and_retry_recovery() {
    let updater = MockUpdateServer::start(MockUpdateMode::TamperedSig)
        .await
        .unwrap();

    // 1. Tampered Ed25519 signature MUST hard-block launch on Screen::Updating.
    let p1 = TestPlatform::new();
    let mut cfg1 = make_test_config(temp_dir("upd-err"), Arc::clone(&p1), vec![]);
    cfg1.enforce_updates = true;
    cfg1.update_manifest_url = updater.manifest_url();
    cfg1.update_pubkey = Some(updater.pubkey_hex().to_string());

    let mut d1 = AppDriver::boot(cfg1, Arc::clone(&p1), DESKTOP).await.unwrap();
    d1.wait_for_text("Update Check Required", Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(d1.app.screen, Screen::Updating);
    assert!(matches!(d1.app.update_stage, UpdateStage::Error(_)));
    assert!(d1.find_text_contains("signature verification failed"));

    // 2. Fix server signature & click "Retry Update Check" -> recovers to Login!
    updater.set_mode(MockUpdateMode::UpToDate).await;
    d1.click_id("retry-update").await.unwrap();
    d1.wait_until(Duration::from_secs(10), "transition to login", |d| {
        d.app.screen == Screen::Login
    })
    .await
    .unwrap();
    assert!(d1.find_text("Continue with Discord"));

    // 3. Available update v9.9.9 -> downloads, verifies SHA-256 + Ed25519, stages install, triggers relaunch.
    updater
        .set_mode(MockUpdateMode::UpdateAvailable {
            version: "9.9.9".into(),
            notes: "QA Mandatory Release".into(),
        })
        .await;
    let p2 = TestPlatform::new();
    let mut cfg2 = make_test_config(temp_dir("upd-dl"), Arc::clone(&p2), vec![]);
    cfg2.enforce_updates = true;
    cfg2.update_manifest_url = updater.manifest_url();
    cfg2.update_pubkey = Some(updater.pubkey_hex().to_string());

    let mut d2 = AppDriver::boot(cfg2, Arc::clone(&p2), DESKTOP).await.unwrap();
    d2.wait_until(Duration::from_secs(15), "relaunch called", |_| {
        p2.relaunch_called()
    })
    .await
    .unwrap();
    assert_eq!(p2.staged_update_size(), Some(updater.archive_len()));
}

#[tokio::test]
async fn test_02_login_oauth_pkce_and_advanced_controls() {
    let discord = DummyDiscordServer::start().await.unwrap();
    discord.add_guild("g_off", "Official SilenceCord").await;
    let alice = DummyAccount::preset("alice_dummy", &["g_off"]);
    discord.add_account(alice.clone()).await;

    let platform = TestPlatform::new();
    platform.set_dummy_oauth(discord.endpoints(), "alice_dummy");

    // Start with empty client ID so Advanced panel opens automatically.
    let data_dir = temp_dir("login-pkce");
    let mut cfg = make_test_config(data_dir.clone(), Arc::clone(&platform), vec![]);
    cfg.env_client_id = None;
    let mut d = AppDriver::boot(cfg, Arc::clone(&platform), DESKTOP)
        .await
        .unwrap();
    assert_eq!(d.app.screen, Screen::Login);
    assert!(d.app.show_advanced_login);

    // Type client ID through the real iced text_input!
    d.click_and_type_id("login-client-id", "123456789012345678", false)
        .await
        .unwrap();
    assert_eq!(d.app.oauth_client_id_input, "123456789012345678");

    // Toggle advanced panel closed and reopen via real button click.
    d.click_text_contains("Hide Advanced").await.unwrap();
    assert!(!d.app.show_advanced_login);
    d.click_text_contains("Advanced:").await.unwrap();
    assert!(d.app.show_advanced_login);

    // Complete real PKCE S256 OAuth dance via dummy server.
    d.click_text("Continue with Discord").await.unwrap();
    d.wait_for_node_ready(Duration::from_secs(10))
        .await
        .unwrap();
    d.wait_for_text("@alice_dummy", Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(d.app.screen, Screen::Main);
    assert!(data_dir.join("silencecord.db").exists());
}

#[tokio::test]
async fn test_03_federated_ledgers_phonebook_discoverability_and_presence() {
    let discord = DummyDiscordServer::start().await.unwrap();
    discord.add_guild("g_official", "Official Server").await;
    discord.add_guild("g_community", "Community Squad").await;

    let alice = DummyAccount::preset("alice", &["g_official", "g_community"]);
    let bob = DummyAccount::preset("bob", &["g_official"]);
    let charlie = DummyAccount::preset("charlie", &["g_community"]);
    discord.add_account(alice.clone()).await;
    discord.add_account(bob.clone()).await;
    discord.add_account(charlie.clone()).await;

    let b1 = Arc::new(MockGuildBackend::new());
    discord.sync_to_mock_ledger(&b1, &["g_official"]).await;
    let bot1 = LedgerServer::new(
        LedgerServerConfig {
            data_dir: temp_dir("bot1"),
            official_guild_id: Some("g_official".into()),
            official_server_invite: None,
            bot_invite_url: None,
            dev_mock_guild: true,
        },
        b1 as Arc<dyn GuildBackend>,
    )
    .unwrap();
    let addr1 = bot1.serve_tcp(0).await.unwrap().to_string();

    let b2 = Arc::new(MockGuildBackend::new());
    discord.sync_to_mock_ledger(&b2, &["g_community"]).await;
    let bot2 = LedgerServer::new(
        LedgerServerConfig {
            data_dir: temp_dir("bot2"),
            official_guild_id: None,
            official_server_invite: None,
            bot_invite_url: None,
            dev_mock_guild: true,
        },
        b2 as Arc<dyn GuildBackend>,
    )
    .unwrap();
    let addr2 = bot2.serve_tcp(0).await.unwrap().to_string();

    let mut d_alice = login_driver(
        "alice",
        temp_dir("l-alice"),
        &discord,
        &alice,
        vec![addr1.clone(), addr2.clone()],
    )
    .await;
    let mut d_bob = login_driver(
        "bob",
        temp_dir("l-bob"),
        &discord,
        &bob,
        vec![addr1.clone()],
    )
    .await;
    let mut d_charlie = login_driver(
        "charlie",
        temp_dir("l-charlie"),
        &discord,
        &charlie,
        vec![addr2.clone()],
    )
    .await;

    // Refresh phonebooks via UI button!
    d_alice.click_id("ledger-refresh").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "alice sees 2 guild dirs", |d| {
            d.app.ledger_directories.len() == 2
        })
        .await
        .unwrap();
    // Ledger dropdown MUST default to the first/official server and only render its members.
    let first_gid = d_alice.app.ledger_directories[0].guild_id.clone();
    assert_eq!(
        d_alice.app.selected_ledger_guild_id.as_deref(),
        Some(first_gid.as_str())
    );
    if first_gid == "g_official" {
        assert!(d_alice.find_text_contains("@bob"));
        assert!(!d_alice.find_text_contains("@charlie"));
    } else {
        assert!(d_alice.find_text_contains("@charlie"));
        assert!(!d_alice.find_text_contains("@bob"));
    }
    // Switching the ledger dropdown flips which server's members are displayed.
    let other_gid = if first_gid == "g_official" {
        "g_community"
    } else {
        "g_official"
    };
    let other_label = d_alice
        .app
        .ledger_directories
        .iter()
        .find(|d| d.guild_id == other_gid)
        .map(|d| format!("{} ({})", d.guild_name, d.members.len()))
        .unwrap();
    d_alice
        .dispatch(Message::SelectLedger(LedgerOption {
            guild_id: other_gid.to_string(),
            label: other_label,
        }))
        .await
        .unwrap();
    if other_gid == "g_official" {
        assert!(d_alice.find_text_contains("@bob"));
        assert!(!d_alice.find_text_contains("@charlie"));
    } else {
        assert!(d_alice.find_text_contains("@charlie"));
        assert!(!d_alice.find_text_contains("@bob"));
    }
    // Switch back to Official Server for the rest of the test.
    let off_label = d_alice
        .app
        .ledger_directories
        .iter()
        .find(|d| d.guild_id == "g_official")
        .map(|d| format!("{} ({})", d.guild_name, d.members.len()))
        .unwrap();
    d_alice
        .dispatch(Message::SelectLedger(LedgerOption {
            guild_id: "g_official".into(),
            label: off_label,
        }))
        .await
        .unwrap();

    // Bob MUST NOT see Charlie (strict guild-scoped isolation).
    d_bob.click_id("ledger-refresh").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob sees official dir", |d| {
            !d.app.ledger_directories.is_empty()
        })
        .await
        .unwrap();
    assert!(d_bob.find_text_contains("@alice"));
    assert!(!d_bob.find_text_contains("@charlie"));

    // Bob opens Settings, disables Discoverable, saves -> removed from Alice's phonebook.
    d_bob.click_id("sidebar-settings").await.unwrap();
    assert!(matches!(d_bob.app.modal, Modal::Settings));
    d_bob
        .dispatch(Message::SettingsDiscoverableToggled(false))
        .await
        .unwrap();
    d_bob.click_text("Save Settings").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(5), "settings closed", |d| {
            matches!(d.app.modal, Modal::None)
        })
        .await
        .unwrap();

    d_alice.click_id("ledger-refresh").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "bob hidden after opt-out", |d| {
            !d.app
                .ledger_directories
                .iter()
                .flat_map(|g| g.members.iter())
                .any(|m| m.discord_id == bob.discord_id)
        })
        .await
        .unwrap();

    // Re-enable discoverability, handshake Alice -> Bob, verify Online -> Appear Offline -> Offline.
    d_bob.click_id("sidebar-settings").await.unwrap();
    d_bob
        .dispatch(Message::SettingsDiscoverableToggled(true))
        .await
        .unwrap();
    d_bob.click_text("Save Settings").await.unwrap();
    d_alice.click_id("ledger-refresh").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "bob visible again", |d| {
            d.app
                .ledger_directories
                .iter()
                .flat_map(|g| g.members.iter())
                .any(|m| m.discord_id == bob.discord_id)
        })
        .await
        .unwrap();

    let bob_card = d_alice
        .app
        .ledger_directories
        .iter()
        .flat_map(|g| g.members.iter())
        .find(|m| m.discord_id == bob.discord_id)
        .unwrap()
        .card
        .clone();
    d_alice
        .dispatch(Message::ShakeHandsWithLedgerMember(bob_card))
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob receives handshake", |d| {
            d.app
                .requests
                .iter()
                .any(|r| r.direction == RequestDirection::Incoming && r.status == RequestStatus::Pending)
        })
        .await
        .unwrap();
    d_bob.click_text("Accept").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "alice sees bob contact", |d| {
            d.app.contacts.len() == 1
        })
        .await
        .unwrap();
    d_alice.app.node.as_ref().unwrap().ping_all_contacts().await.unwrap();
    d_alice
        .wait_for_text("Online", Duration::from_secs(5))
        .await
        .unwrap();

    // Bob turns on Appear Offline.
    d_bob.click_id("sidebar-settings").await.unwrap();
    d_bob
        .dispatch(Message::SettingsAppearOfflineToggled(true))
        .await
        .unwrap();
    d_bob.click_text("Save Settings").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(5), "bob appear offline saved", |d| {
            d.app.local_profile.appear_offline
        })
        .await
        .unwrap();
    d_alice.app.node.as_ref().unwrap().ping_all_contacts().await.unwrap();
    d_alice
        .wait_for_text("Offline", Duration::from_secs(5))
        .await
        .unwrap();

    // Ensure Charlie also sees community guild.
    d_charlie.click_id("ledger-refresh").await.unwrap();
    d_charlie
        .wait_until(Duration::from_secs(10), "charlie sees community dir", |d| {
            !d.app.ledger_directories.is_empty()
        })
        .await
        .unwrap();
    assert!(!d_charlie.find_text_contains("@bob"));
}

#[tokio::test]
async fn test_04_handshakes_dedup_reject_and_dm_safety_number_logs() {
    let discord = DummyDiscordServer::start().await.unwrap();
    discord.add_guild("g1", "Main").await;
    let alice = DummyAccount::preset("alice", &["g1"]);
    let bob = DummyAccount::preset("bob", &["g1"]);
    let charlie = DummyAccount::preset("charlie", &["g1"]);
    discord.add_account(alice.clone()).await;
    discord.add_account(bob.clone()).await;
    discord.add_account(charlie.clone()).await;

    let mut d_alice = login_driver("a", temp_dir("h-a"), &discord, &alice, vec![]).await;
    let mut d_bob = login_driver("b", temp_dir("h-b"), &discord, &bob, vec![]).await;
    let mut d_charlie = login_driver("c", temp_dir("h-c"), &discord, &charlie, vec![]).await;

    let bob_uri = d_bob.app.my_contact_uri.clone();
    let charlie_uri = d_charlie.app.my_contact_uri.clone();

    // Send DUPLICATE handshake Alice -> Bob (regression test for v0.1.0 orphaned request bug).
    d_alice.click_text("+ Begin Private Chat").await.unwrap();
    assert!(matches!(d_alice.app.modal, Modal::BeginPrivateChat));
    d_alice
        .click_and_type_id("begin-chat-target", &bob_uri, false)
        .await
        .unwrap();
    d_alice
        .click_and_type_id("begin-chat-intro", "First try!", false)
        .await
        .unwrap();
    d_alice.click_text("Send Request").await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Submit a second identical handshake request directly.
    d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .start_handshake_by_uri(&bob_uri, "Second duplicate!")
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob gets request", |d| {
            d.app
                .requests
                .iter()
                .any(|r| r.direction == RequestDirection::Incoming && r.status == RequestStatus::Pending)
        })
        .await
        .unwrap();

    // Bob MUST have at most 1 pending incoming request from Alice.
    let bob_pending = d_bob
        .app
        .requests
        .iter()
        .filter(|r| r.direction == RequestDirection::Incoming && r.status == RequestStatus::Pending)
        .count();
    assert_eq!(bob_pending, 1, "duplicate handshake should be deduplicated");

    // Accept once -> ZERO pending incoming requests left!
    d_bob.click_text("Accept").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob contact added", |d| {
            d.app.contacts.len() == 1
        })
        .await
        .unwrap();
    let bob_pending_after = d_bob
        .app
        .requests
        .iter()
        .filter(|r| r.direction == RequestDirection::Incoming && r.status == RequestStatus::Pending)
        .count();
    assert_eq!(bob_pending_after, 0, "no orphaned pending request after accept");

    // Test Reject/Ignore flow with Charlie.
    d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .start_handshake_by_uri(&charlie_uri, "Hey Charlie")
        .await
        .unwrap();
    d_charlie
        .wait_until(Duration::from_secs(10), "charlie receives req", |d| {
            d.app
                .requests
                .iter()
                .any(|r| r.direction == RequestDirection::Incoming && r.status == RequestStatus::Pending)
        })
        .await
        .unwrap();
    d_charlie.click_text("Ignore").await.unwrap();
    d_charlie
        .wait_until(Duration::from_secs(5), "charlie ignores req", |d| {
            !d.app
                .requests
                .iter()
                .any(|r| r.direction == RequestDirection::Incoming && r.status == RequestStatus::Pending)
        })
        .await
        .unwrap();
    assert!(d_charlie.app.contacts.is_empty());

    // Alice selects Bob, sends encrypted DM via UI composer!
    d_alice
        .wait_until(Duration::from_secs(10), "alice contact synced", |d| {
            !d.app.contacts.is_empty()
        })
        .await
        .unwrap();
    let dm_gid = d_alice.app.contacts[0].dm_group_id;
    d_alice
        .dispatch(Message::SelectDmContact(dm_gid))
        .await
        .unwrap();
    d_alice
        .click_and_type_id("composer-input", "Hello Bob over E2EE!", true)
        .await
        .unwrap();

    d_bob
        .dispatch(Message::SelectDmContact(dm_gid))
        .await
        .unwrap();
    d_bob
        .wait_for_text("Hello Bob over E2EE!", Duration::from_secs(10))
        .await
        .unwrap();

    // Reply & reactions from Bob (regression test: deterministic order + per-user toggle).
    let alice_msg_id = d_bob
        .app
        .messages
        .iter()
        .find(|m| matches!(&m.msg.content, ChatContent::Text { body, .. } if body == "Hello Bob over E2EE!"))
        .unwrap()
        .msg
        .msg_id;
    for emoji in ["👍", "❤️", "😂"] {
        d_bob
            .dispatch(Message::SendReaction(alice_msg_id, emoji.into()))
            .await
            .unwrap();
    }
    d_bob
        .wait_until(Duration::from_secs(5), "all 3 reactions rendered", |d| {
            d.find_text("👍 1") && d.find_text("❤️ 1") && d.find_text("😂 1")
        })
        .await
        .unwrap();
    let expected_order = vec!["👍 1".to_string(), "❤️ 1".to_string(), "😂 1".to_string()];
    for _ in 0..8 {
        d_bob.tick().await.unwrap();
        let chips: Vec<String> = d_bob
            .dump_visible_texts()
            .into_iter()
            .filter(|t| t == "👍 1" || t == "❤️ 1" || t == "😂 1" || t == "👍 2")
            .collect();
        assert_eq!(chips, expected_order, "reaction chips must keep deterministic order across ticks");
    }
    // Clicking 👍 a second time from the same user toggles it off instead of duplicating to 👍 2.
    d_bob
        .dispatch(Message::SendReaction(alice_msg_id, "👍".into()))
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(5), "thumbs-up toggled off", |d| {
            !d.find_text("👍 1") && !d.find_text("👍 2") && d.find_text("❤️ 1") && d.find_text("😂 1")
        })
        .await
        .unwrap();

    d_bob
        .dispatch(Message::SetReplyTo(Some(alice_msg_id)))
        .await
        .unwrap();
    d_bob
        .click_and_type_id("composer-input", "Got it loud and clear!", true)
        .await
        .unwrap();
    d_alice
        .wait_for_text("Got it loud and clear!", Duration::from_secs(10))
        .await
        .unwrap();

    // Safety Numbers match on both peers!
    d_alice.click_id("btn-safety-number").await.unwrap();
    d_bob.click_id("btn-safety-number").await.unwrap();
    let a_sn = d_alice
        .app
        .my_pub
        .as_ref()
        .unwrap()
        .safety_number(&d_alice.app.contacts[0].pub_identity);
    let b_sn = d_bob
        .app
        .my_pub
        .as_ref()
        .unwrap()
        .safety_number(&d_bob.app.contacts[0].pub_identity);
    assert_eq!(a_sn, b_sn);
    assert!(d_alice.find_text(&a_sn));
    d_alice.click_id("modal-close").await.unwrap();

    // Open Settings -> Connection Logs -> Copy Logs populates clipboard!
    d_alice.click_id("sidebar-settings").await.unwrap();
    d_alice
        .click_text_contains("Connection Logs")
        .await
        .unwrap();
    assert!(matches!(d_alice.app.modal, Modal::ConnectionLogs));
    d_alice.click_id("logs-copy").await.unwrap();
    let copied = d_alice.platform.last_clipboard().unwrap_or_default();
    assert!(copied.contains("SilenceCord started"));
}

#[tokio::test]
async fn test_05_media_exif_strip_gif_and_resumable_video_streaming() {
    let discord = DummyDiscordServer::start().await.unwrap();
    discord.add_guild("g1", "Media").await;
    let alice = DummyAccount::preset("alice", &["g1"]);
    let bob = DummyAccount::preset("bob", &["g1"]);
    discord.add_account(alice.clone()).await;
    discord.add_account(bob.clone()).await;

    let mut d_alice = login_driver("ma", temp_dir("m-a"), &discord, &alice, vec![]).await;
    let mut d_bob = login_driver("mb", temp_dir("m-b"), &discord, &bob, vec![]).await;

    let bob_uri = d_bob.app.my_contact_uri.clone();
    d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .start_handshake_by_uri(&bob_uri, "media test")
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob req", |d| !d.app.requests.is_empty())
        .await
        .unwrap();
    d_bob.click_text("Accept").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "alice contact", |d| !d.app.contacts.is_empty())
        .await
        .unwrap();
    let dm_gid = d_alice.app.contacts[0].dm_group_id;
    d_alice.dispatch(Message::SelectDmContact(dm_gid)).await.unwrap();
    d_bob.dispatch(Message::SelectDmContact(dm_gid)).await.unwrap();

    // 1. Send JPEG with EXIF marker via UI attachment button (TestPlatform file pick).
    let exif_path = temp_dir("media-src").join("secret_photo.jpg");
    std::fs::write(&exif_path, media_fixtures::make_jpeg_with_exif(160, 120)).unwrap();
    d_alice.platform.queue_attachment_pick(exif_path.clone());
    d_alice.click_id("composer-attach").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "image decrypted or button visible", |d| {
            !d.app.decrypted_images.is_empty() || d.find_text_contains("Decrypt & View")
        })
        .await
        .unwrap();
    if d_bob.app.decrypted_images.is_empty() && d_bob.find_text("Decrypt & View") {
        d_bob.click_text("Decrypt & View").await.unwrap();
    }
    d_bob
        .wait_until(Duration::from_secs(10), "image decrypted", |d| {
            !d.app.decrypted_images.is_empty()
        })
        .await
        .unwrap();

    // Verify EXIF marker was stripped from the transmitted ciphertext plaintext!
    let img_ptr = d_bob
        .app
        .messages
        .iter()
        .find_map(|m| match &m.msg.content {
            ChatContent::Text { attachments, .. } => {
                attachments.iter().find(|p| p.filename.ends_with(".jpg")).cloned()
            }
            _ => None,
        })
        .unwrap();
    let save_path = temp_dir("media-out").join("decrypted.jpg");
    d_bob.platform.queue_save_path(save_path.clone());
    d_bob.dispatch(Message::SaveMediaToDisk(img_ptr.clone())).await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "image saved", |_| save_path.exists())
        .await
        .unwrap();
    let saved_bytes = std::fs::read(&save_path).unwrap();
    assert!(
        !saved_bytes
            .windows(media_fixtures::EXIF_MARKER.len())
            .any(|w| w == media_fixtures::EXIF_MARKER.as_bytes()),
        "EXIF secret marker must be stripped before encryption!"
    );

    // Lightbox opens & closes cleanly.
    d_bob.dispatch(Message::OpenImageLightbox(img_ptr)).await.unwrap();
    assert!(matches!(d_bob.app.modal, Modal::ImageLightbox { .. }));
    d_bob.click_id("modal-close").await.unwrap();

    // 2. Send animated GIF -> recipient decodes multiple frames!
    let gif_path = temp_dir("media-src").join("anim.gif");
    std::fs::write(&gif_path, media_fixtures::make_animated_gif(48, 48)).unwrap();
    d_alice.platform.queue_attachment_pick(gif_path);
    d_alice.click_id("composer-attach").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "gif decoded or button visible", |d| {
            d.app.gif_animations.values().any(|g| g.frames.len() >= 2)
                || d.find_text_contains("Decrypt & View")
        })
        .await
        .unwrap();
    if !d_bob.app.gif_animations.values().any(|g| g.frames.len() >= 2)
        && d_bob.find_text("Decrypt & View")
    {
        d_bob.click_text("Decrypt & View").await.unwrap();
    }
    d_bob
        .wait_until(Duration::from_secs(10), "gif decoded", |d| {
            d.app.gif_animations.values().any(|g| g.frames.len() >= 2)
        })
        .await
        .unwrap();

    // 3. Large resumable blob test (1.5 MiB) via MediaStreamReq + .scmf.part resume.
    let blob_path = temp_dir("media-src").join("payload.bin");
    let raw_blob = media_fixtures::make_large_blob(1536 * 1024);
    std::fs::write(&blob_path, &raw_blob).unwrap();
    d_alice.platform.queue_attachment_pick(blob_path);
    d_alice.click_id("composer-attach").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "blob message arrived", |d| {
            d.app.messages.iter().any(|m| {
                matches!(&m.msg.content, ChatContent::Text { attachments, .. }
                    if attachments.iter().any(|p| p.filename == "payload.bin"))
            })
        })
        .await
        .unwrap();
    let blob_ptr = d_bob
        .app
        .messages
        .iter()
        .find_map(|m| match &m.msg.content {
            ChatContent::Text { attachments, .. } => {
                attachments.iter().find(|p| p.filename == "payload.bin").cloned()
            }
            _ => None,
        })
        .unwrap();
    // Seed a partial .scmf.part file with the first 256 KiB from Alice's encrypted blob to test resume!
    let alice_ct = d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .load_media_blob(&blob_ptr.media_id)
        .await
        .unwrap()
        .unwrap();
    let part_path = d_bob
        .app
        .config
        .data_dir
        .join("encrypted_blobs")
        .join(format!("{}.scmf.part", hex::encode(blob_ptr.media_id)));
    std::fs::create_dir_all(part_path.parent().unwrap()).unwrap();
    std::fs::write(&part_path, &alice_ct[..256 * 1024]).unwrap();

    let downloaded_ct = d_bob
        .app
        .node
        .as_ref()
        .unwrap()
        .download_media(&blob_ptr)
        .await
        .unwrap();
    assert_eq!(downloaded_ct, alice_ct, "resumed download must match exact ciphertext");
    assert!(!part_path.exists(), ".scmf.part should be renamed on completion");

    // 4. Real MP4 video streaming & in-memory Video Player modal (when ffmpeg is installed).
    if let Some(mp4_bytes) = media_fixtures::make_test_mp4(2) {
        let vid_path = temp_dir("media-src").join("qa_clip.mp4");
        std::fs::write(&vid_path, mp4_bytes).unwrap();
        d_alice.platform.queue_attachment_pick(vid_path);
        d_alice.click_id("composer-attach").await.unwrap();
        d_bob
            .wait_for_text("▶ Play Encrypted", Duration::from_secs(15))
            .await
            .unwrap();
        // Regression test: video thumbnail Handle must be cached once and keep the exact same ID across ticks.
        let vid_ptr = d_bob
            .app
            .messages
            .iter()
            .find_map(|m| match &m.msg.content {
                ChatContent::Text { attachments, .. } => {
                    attachments.iter().find(|p| p.filename == "qa_clip.mp4").cloned()
                }
                _ => None,
            })
            .unwrap();
        if vid_ptr.thumbnail_bytes.is_some() {
            d_bob
                .wait_until(Duration::from_secs(5), "video thumbnail cached", |d| {
                    d.app.media_thumbnails.contains_key(&vid_ptr.media_id)
                })
                .await
                .unwrap();
            let initial_id = d_bob
                .app
                .media_thumbnails
                .get(&vid_ptr.media_id)
                .unwrap()
                .id();
            for _ in 0..6 {
                d_bob.tick().await.unwrap();
            }
            assert_eq!(
                d_bob.app.media_thumbnails.get(&vid_ptr.media_id).unwrap().id(),
                initial_id,
                "video thumbnail Handle ID must stay stable across refresh ticks"
            );
        }
        d_bob.click_text("▶ Play Encrypted").await.unwrap();
        d_bob
            .wait_until(Duration::from_secs(15), "video modal decoded frame", |d| {
                d.app
                    .video_state
                    .as_ref()
                    .map(|vs| vs.current_frame.is_some())
                    .unwrap_or(false)
            })
            .await
            .unwrap();
        assert!(matches!(d_bob.app.modal, Modal::VideoPlayer));
        d_bob.click_id("video-play-toggle").await.unwrap();
        assert!(d_bob.app.video_state.as_ref().unwrap().playing);
        d_bob.click_id("video-play-toggle").await.unwrap();
        assert!(!d_bob.app.video_state.as_ref().unwrap().playing);
        d_bob.click_id("modal-close").await.unwrap();
    }
}

#[tokio::test]
async fn test_06_mls_group_chat_custom_invites_and_restart_persistence() {
    let discord = DummyDiscordServer::start().await.unwrap();
    discord.add_guild("g1", "Groups").await;
    let alice = DummyAccount::preset("alice", &["g1"]);
    let bob = DummyAccount::preset("bob", &["g1"]);
    let charlie = DummyAccount::preset("charlie", &["g1"]);
    discord.add_account(alice.clone()).await;
    discord.add_account(bob.clone()).await;
    discord.add_account(charlie.clone()).await;

    let alice_dir = temp_dir("grp-a");
    let mut d_alice = login_driver("ga", alice_dir.clone(), &discord, &alice, vec![]).await;
    let mut d_bob = login_driver("gb", temp_dir("grp-b"), &discord, &bob, vec![]).await;
    let mut d_charlie = login_driver("gc", temp_dir("grp-c"), &discord, &charlie, vec![]).await;

    // Pair Alice <-> Bob so Alice can send a DM invite card to Bob.
    let bob_uri = d_bob.app.my_contact_uri.clone();
    d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .start_handshake_by_uri(&bob_uri, "group test")
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob req", |d| !d.app.requests.is_empty())
        .await
        .unwrap();
    d_bob.click_text("Accept").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "alice sees bob", |d| !d.app.contacts.is_empty())
        .await
        .unwrap();
    let dm_gid = d_alice.app.contacts[0].dm_group_id;

    // Create group via real UI "+" button with custom icon!
    d_alice.click_id("rail-add-group").await.unwrap();
    assert!(matches!(d_alice.app.modal, Modal::CreateGroup { .. }));
    let icon_bytes = media_fixtures::make_jpeg_with_exif(64, 64);
    d_alice.platform.queue_image_pick("icon.jpg", icon_bytes);
    d_alice.click_text("Pick Custom Group Icon").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(5), "icon loaded", |d| {
            d.app.group_icon_bytes.is_some()
        })
        .await
        .unwrap();
    d_alice
        .click_and_type_id("group-name-input", "Alpha Squad", false)
        .await
        .unwrap();
    // Select Bob to receive an invite card right away.
    let bob_pk = d_alice.app.contacts[0].pub_identity.ed25519_pub;
    d_alice
        .dispatch(Message::ToggleInviteContact(bob_pk))
        .await
        .unwrap();
    d_alice.click_text("Create & Send Invites").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "alice in Alpha Squad", |d| {
            d.app.groups.iter().any(|g| g.metadata.name == "Alpha Squad")
        })
        .await
        .unwrap();
    let squad_gid = d_alice
        .app
        .groups
        .iter()
        .find(|g| g.metadata.name == "Alpha Squad")
        .unwrap()
        .metadata
        .group_id;

    // Bob accepts the DM invite card via UI!
    d_bob.dispatch(Message::SelectDmContact(dm_gid)).await.unwrap();
    d_bob
        .wait_for_text("Join Group", Duration::from_secs(10))
        .await
        .unwrap();
    d_bob.click_text("Join Group").await.unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob joined Alpha Squad", |d| {
            d.app.groups.iter().any(|g| g.metadata.group_id == squad_gid)
        })
        .await
        .unwrap();

    // Alice generates a custom silence://invite/... link with QR code and copies it via UI!
    d_alice
        .dispatch(Message::SelectGroupTab(squad_gid))
        .await
        .unwrap();
    d_alice.click_text("Invite Friends / Create Link").await.unwrap();
    d_alice.click_text("Generate Invite Link").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(5), "invite generated", |d| {
            d.app.generated_invite_uri.starts_with("silence://invite/")
                && d.app.generated_invite_qr.is_some()
        })
        .await
        .unwrap();
    d_alice.click_id("copy-invite-uri").await.unwrap();
    let invite_uri = d_alice.platform.last_clipboard().unwrap();
    assert!(invite_uri.starts_with("silence://invite/"));
    d_alice.click_id("modal-close").await.unwrap();

    // Charlie joins via Join Group modal pasting the URI!
    d_charlie
        .click_text("Join Group via Invite Link")
        .await
        .unwrap();
    d_charlie
        .click_and_type_id("join-invite-input", &invite_uri, false)
        .await
        .unwrap();
    d_charlie.click_id("join-invite-submit").await.unwrap();
    d_charlie
        .wait_until(Duration::from_secs(10), "charlie joined Alpha Squad", |d| {
            d.app.groups.iter().any(|g| g.metadata.group_id == squad_gid)
        })
        .await
        .unwrap();

    // 3-way MLS encrypted group messaging!
    d_alice
        .click_and_type_id("composer-input", "Welcome squad!", true)
        .await
        .unwrap();
    d_bob
        .dispatch(Message::SelectGroupTab(squad_gid))
        .await
        .unwrap();
    d_charlie
        .dispatch(Message::SelectGroupTab(squad_gid))
        .await
        .unwrap();
    d_bob
        .wait_for_text("Welcome squad!", Duration::from_secs(10))
        .await
        .unwrap();
    d_charlie
        .wait_for_text("Welcome squad!", Duration::from_secs(10))
        .await
        .unwrap();

    // Restart persistence test: drop Alice's AppDriver & boot a fresh AppDriver on the SAME data_dir!
    drop(d_alice);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let p_restart = TestPlatform::new();
    let cfg_restart = make_test_config(alice_dir, Arc::clone(&p_restart), vec![]);
    let mut d_restarted = AppDriver::boot(cfg_restart, p_restart, DESKTOP)
        .await
        .unwrap();
    d_restarted
        .wait_for_node_ready(Duration::from_secs(10))
        .await
        .unwrap();
    d_restarted
        .wait_until(Duration::from_secs(10), "reloaded group + contact", |d| {
            d.app.screen == Screen::Main
                && !d.app.contacts.is_empty()
                && d.app.groups.iter().any(|g| g.metadata.name == "Alpha Squad")
        })
        .await
        .unwrap();
    d_restarted
        .dispatch(Message::SelectGroupTab(squad_gid))
        .await
        .unwrap();
    assert_eq!(d_restarted.app.active_tab, ActiveTab::Group(squad_gid));
    d_restarted
        .wait_for_text("Welcome squad!", Duration::from_secs(10))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_07_disappearing_messages_on_view_and_media_purge() {
    let discord = DummyDiscordServer::start().await.unwrap();
    discord.add_guild("g1", "Ephemeral").await;
    let alice = DummyAccount::preset("alice", &["g1"]);
    let bob = DummyAccount::preset("bob", &["g1"]);
    discord.add_account(alice.clone()).await;
    discord.add_account(bob.clone()).await;

    let mut d_alice = login_driver("ea", temp_dir("exp-a"), &discord, &alice, vec![]).await;
    let mut d_bob = login_driver("eb", temp_dir("exp-b"), &discord, &bob, vec![]).await;

    let bob_uri = d_bob.app.my_contact_uri.clone();
    d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .start_handshake_by_uri(&bob_uri, "burn test")
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob req", |d| !d.app.requests.is_empty())
        .await
        .unwrap();
    d_bob.click_text("Accept").await.unwrap();
    d_alice
        .wait_until(Duration::from_secs(10), "alice sees bob", |d| !d.app.contacts.is_empty())
        .await
        .unwrap();
    let dm_gid = d_alice.app.contacts[0].dm_group_id;
    d_alice.dispatch(Message::SelectDmContact(dm_gid)).await.unwrap();

    // 1. Alice sets disappearing timer via UI preset -> Bob receives and syncs it!
    d_alice
        .dispatch(Message::SetDisappearingTimer(DisappearingPreset::Secs30))
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(10), "bob synced 30s timer", |d| {
            d.app
                .node
                .as_ref()
                .is_some()
                && d.app.requests.iter().all(|r| r.status != RequestStatus::Pending)
        })
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if d_bob
            .app
            .node
            .as_ref()
            .unwrap()
            .get_group_disappearing_ttl(&dm_gid)
            .await
            .unwrap()
            == Some(30)
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "bob never synced 30s timer");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 2. Use a short 1s TTL to verify on-viewing countdown + true deletion end-to-end.
    d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .set_group_disappearing_ttl(&dm_gid, Some(1))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if d_bob
            .app
            .node
            .as_ref()
            .unwrap()
            .get_group_disappearing_ttl(&dm_gid)
            .await
            .unwrap()
            == Some(1)
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "bob never synced 1s timer");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Move Bob back to the Welcome screen (accepting a handshake auto-opens the DM).
    d_bob.app.active_dm_group_id = None;
    d_bob.tick().await.unwrap();
    assert!(d_bob.app.active_dm_group_id.is_none());
    d_alice
        .click_and_type_id("composer-input", "top secret burn after reading", true)
        .await
        .unwrap();
    let img_path = temp_dir("exp-src").join("secret.jpg");
    std::fs::write(&img_path, media_fixtures::make_jpeg_with_exif(120, 90)).unwrap();
    d_alice.platform.queue_attachment_pick(img_path);
    d_alice.click_id("composer-attach").await.unwrap();

    // Wait for Bob's node to receive both encrypted messages while unviewed.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let media_id = loop {
        let msgs = d_bob
            .app
            .node
            .as_ref()
            .unwrap()
            .list_ordered_messages(&dm_gid)
            .await
            .unwrap();
        let found = msgs.iter().find_map(|m| match m.msg.content.unwrap_inner() {
            ChatContent::Text { attachments, .. } => attachments.first().map(|p| p.media_id),
            _ => None,
        });
        let has_text = msgs.iter().any(|m| {
            matches!(
                m.msg.content.unwrap_inner(),
                ChatContent::Text { body, .. } if body == "top secret burn after reading"
            )
        });
        if has_text {
            if let Some(mid) = found {
                break mid;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "bob never received expiring msgs");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Wait past 1s TTL: Alice already viewed on send -> purged! Bob has NOT viewed -> still intact!
    tokio::time::sleep(Duration::from_millis(1400)).await;
    d_alice.tick().await.unwrap();
    d_alice.app.node.as_ref().unwrap().purge_expired_messages().await.unwrap();
    d_alice.tick().await.unwrap();
    assert!(
        !d_alice
            .app
            .node
            .as_ref()
            .unwrap()
            .list_ordered_messages(&dm_gid)
            .await
            .unwrap()
            .iter()
            .any(|m| matches!(
                m.msg.content.unwrap_inner(),
                ChatContent::Text { body, .. } if body == "top secret burn after reading"
            )),
        "sender's expiring message must be purged after TTL"
    );
    assert!(
        !d_alice
            .app
            .node
            .as_ref()
            .unwrap()
            .has_media_blob(&media_id)
            .await,
        "sender's expiring encrypted blob must be deleted from disk"
    );

    d_bob.app.node.as_ref().unwrap().purge_expired_messages().await.unwrap();
    assert!(
        d_bob
            .app
            .node
            .as_ref()
            .unwrap()
            .list_ordered_messages(&dm_gid)
            .await
            .unwrap()
            .iter()
            .any(|m| matches!(
                m.msg.content.unwrap_inner(),
                ChatContent::Text { body, .. } if body == "top secret burn after reading"
            )),
        "unviewed expiring message must NOT be purged before recipient opens the chat"
    );

    // Now Bob opens/views the DM -> countdown starts on viewing!
    d_bob.dispatch(Message::SelectDmContact(dm_gid)).await.unwrap();
    d_bob
        .wait_for_text("top secret burn after reading", Duration::from_secs(5))
        .await
        .unwrap();
    d_bob
        .wait_until(Duration::from_secs(5), "bob decrypted expiring image", |d| {
            d.app.decrypted_images.contains_key(&media_id)
        })
        .await
        .unwrap();

    // Wait past 1s TTL after viewing -> Bob's message, UI handles, and disk blob are all purged!
    tokio::time::sleep(Duration::from_millis(1400)).await;
    d_bob.app.node.as_ref().unwrap().purge_expired_messages().await.unwrap();
    d_bob.dispatch(Message::SelectDmContact(dm_gid)).await.unwrap();
    assert!(
        !d_bob.find_text_contains("top secret burn after reading"),
        "viewed expiring message must disappear from Bob's UI"
    );
    assert!(
        !d_bob.app.decrypted_images.contains_key(&media_id),
        "expired image handle must be evicted from memory"
    );
    assert!(
        !d_bob
            .app
            .node
            .as_ref()
            .unwrap()
            .has_media_blob(&media_id)
            .await,
        "expired encrypted blob must be deleted from disk"
    );
}
