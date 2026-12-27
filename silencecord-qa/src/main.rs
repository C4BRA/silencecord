use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use iced::Size;
use serde::{Deserialize, Serialize};
use silence_protocol::ChatContent;
use silencecord_bot::{GuildBackend, LedgerServer, LedgerServerConfig, MockGuildBackend};
use silencecord_client::state::{DisappearingPreset, Message, Modal, Screen};
use silencecord_qa::media_fixtures;
use silencecord_qa::{
    make_test_config, temp_dir, AppDriver, DummyAccount, DummyDiscordServer, DummySwarm,
    MockUpdateMode, MockUpdateServer, SwarmTransport, TestPlatform,
};

#[derive(Parser, Debug)]
#[command(
    name = "silencecord-qa",
    about = "Agentic headless UI tester, visual gallery generator, and dummy-account swarm for SilenceCord"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Walk every SilenceCord screen & modal headlessly, save PNG screenshots, and emit report.json.
    Report {
        #[arg(long, default_value = "target/qa-report")]
        out_dir: PathBuf,
    },
    /// Boot an interactive dummy-account swarm + ledger bot (local TCP or real embedded Tor).
    DummySwarm {
        /// Use real embedded Tor v3 .onion services instead of local TCP.
        #[arg(long)]
        tor: bool,
        /// Use fast local TCP instead of Tor (default when --tor is not set).
        #[arg(long)]
        local: bool,
        /// Number of dummy Discord accounts to launch (1..=6).
        #[arg(long, default_value_t = 3)]
        accounts: usize,
        /// Optional persistent data directory for the swarm.
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Execute a JSON script of ad-hoc UI steps against a live sandbox and print JSON results.
    RunScript {
        script_path: PathBuf,
    },
}

#[derive(Serialize)]
struct ShotEntry {
    name: String,
    file: String,
    ok: bool,
    elapsed_ms: u128,
    detail: String,
}

#[derive(Serialize)]
struct QaReport {
    passed: bool,
    total_ms: u128,
    ffmpeg_available: bool,
    screenshots: Vec<ShotEntry>,
    warnings: Vec<String>,
}

#[derive(Deserialize)]
struct ScriptFile {
    #[serde(default)]
    size: Option<(f32, f32)>,
    #[serde(default)]
    login_dummy: Option<String>,
    steps: Vec<ScriptStep>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ScriptStep {
    ClickId { id: String },
    ClickText { text: String },
    ClickTextContains { needle: String },
    TypeId { id: String, text: String, #[serde(default)] enter: bool },
    WaitText { needle: String, #[serde(default = "default_timeout_ms")] timeout_ms: u64 },
    Tick { #[serde(default = "default_ticks")] count: usize },
    Screenshot { path: String },
    Dump,
}

fn default_timeout_ms() -> u64 {
    8000
}
fn default_ticks() -> usize {
    1
}

#[tokio::main]
async fn main() -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Report { out_dir } => run_report(out_dir).await,
        Cmd::DummySwarm {
            tor,
            local: _,
            accounts,
            data_dir,
        } => run_dummy_swarm(tor, accounts, data_dir).await,
        Cmd::RunScript { script_path } => run_script(script_path).await,
    }
}

async fn run_report(out_dir: PathBuf) -> Result<(), String> {
    let start_all = Instant::now();
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let mut shots = Vec::new();
    let mut warnings = Vec::new();
    let desktop = Size::new(1240.0, 800.0);
    let compact = Size::new(900.0, 600.0);

    let capture = |shots: &mut Vec<ShotEntry>,
                   driver: &AppDriver,
                   name: &str,
                   file: &str,
                   ok: bool,
                   t0: Instant,
                   detail: &str| {
        let path = out_dir.join(file);
        let save_res = driver.save_screenshot(&path);
        let (final_ok, final_detail) = match save_res {
            Ok(()) => (ok, detail.to_string()),
            Err(e) => (false, format!("{detail}; screenshot error: {e}")),
        };
        println!(
            "[{}] {} ({file}) — {}ms",
            if final_ok { "PASS" } else { "FAIL" },
            name,
            t0.elapsed().as_millis()
        );
        shots.push(ShotEntry {
            name: name.to_string(),
            file: file.to_string(),
            ok: final_ok,
            elapsed_ms: t0.elapsed().as_millis(),
            detail: final_detail,
        });
    };

    // 1. Updating Error Screen
    let t0 = Instant::now();
    let updater = MockUpdateServer::start(MockUpdateMode::TamperedSig)
        .await
        .map_err(|e| e.to_string())?;
    let p_upd = TestPlatform::new();
    let mut cfg_upd = make_test_config(temp_dir("rpt-upd"), Arc::clone(&p_upd), vec![]);
    cfg_upd.enforce_updates = true;
    cfg_upd.update_manifest_url = updater.manifest_url();
    cfg_upd.update_pubkey = Some(updater.pubkey_hex().to_string());
    let mut d_upd = AppDriver::boot(cfg_upd, p_upd, desktop).await?;
    let ok = d_upd
        .wait_for_text("Update Check Required", Duration::from_secs(10))
        .await
        .is_ok();
    capture(
        &mut shots,
        &d_upd,
        "Updating Error (Tampered Sig)",
        "01_updating_error.png",
        ok,
        t0,
        "Hard-blocked on Ed25519 signature error",
    );

    // 2. Recover to Login Screen (with Advanced expanded)
    let t0 = Instant::now();
    updater.set_mode(MockUpdateMode::UpToDate).await;
    d_upd.click_id("retry-update").await?;
    let ok = d_upd
        .wait_until(Duration::from_secs(10), "login", |d| {
            d.app.screen == Screen::Login
        })
        .await
        .is_ok();
    let _ = d_upd.click_text_contains("Advanced:").await;
    capture(
        &mut shots,
        &d_upd,
        "Login Screen (Advanced)",
        "02_login_screen.png",
        ok && d_upd.find_text("Continue with Discord"),
        t0,
        "Retry recovered to Login with PKCE S256 UI",
    );
    drop(d_upd);

    // Boot sandbox: Dummy Discord + Ledger + Alice & Bob
    let discord = DummyDiscordServer::start().await.map_err(|e| e.to_string())?;
    discord.add_guild("g_off", "silencecord").await;
    discord.add_guild("g_comm", "Community Squad").await;
    let alice = DummyAccount::preset("alice", &["g_off", "g_comm"]);
    let bob = DummyAccount::preset("bob", &["g_off"]);
    let charlie = DummyAccount::preset("charlie", &["g_comm"]);
    discord.add_account(alice.clone()).await;
    discord.add_account(bob.clone()).await;
    discord.add_account(charlie.clone()).await;

    let backend = Arc::new(MockGuildBackend::new());
    discord.sync_to_mock_ledger(&backend, &[]).await;
    let ledger = LedgerServer::new(
        LedgerServerConfig {
            data_dir: temp_dir("rpt-bot"),
            official_guild_id: Some("g_off".into()),
            official_server_invite: Some("https://discord.gg/silencecord-qa".into()),
            bot_invite_url: Some("https://discord.com/oauth2/authorize?client_id=0".into()),
            dev_mock_guild: true,
        },
        backend as Arc<dyn GuildBackend>,
    )
    .map_err(|e| e.to_string())?;
    let ledger_addr = ledger.serve_tcp(0).await.map_err(|e| e.to_string())?.to_string();

    let pa = TestPlatform::new();
    pa.set_dummy_oauth(discord.endpoints(), "alice");
    let mut d_alice = AppDriver::boot(
        make_test_config(temp_dir("rpt-alice"), Arc::clone(&pa), vec![ledger_addr.clone()]),
        pa,
        desktop,
    )
    .await?;
    d_alice.click_text("Continue with Discord").await?;
    d_alice.wait_for_node_ready(Duration::from_secs(10)).await?;

    let pb = TestPlatform::new();
    pb.set_dummy_oauth(discord.endpoints(), "bob");
    let mut d_bob = AppDriver::boot(
        make_test_config(temp_dir("rpt-bob"), Arc::clone(&pb), vec![ledger_addr.clone()]),
        pb,
        desktop,
    )
    .await?;
    d_bob.click_text("Continue with Discord").await?;
    d_bob.wait_for_node_ready(Duration::from_secs(10)).await?;

    // 3. Main + Server Ledgers
    let t0 = Instant::now();
    d_alice.click_id("ledger-refresh").await?;
    let ok = d_alice
        .wait_until(Duration::from_secs(10), "ledger loaded", |d| {
            d.app.ledger_directories.len() >= 2
        })
        .await
        .is_ok();
    if let Some(off) = d_alice
        .app
        .ledger_directories
        .iter()
        .find(|d| d.guild_id == "g_off")
        .cloned()
    {
        d_alice
            .dispatch(Message::SelectLedger(silencecord_client::state::LedgerOption {
                guild_id: off.guild_id,
                label: format!("{} ({})", off.guild_name, off.members.len()),
            }))
            .await?;
    }
    capture(
        &mut shots,
        &d_alice,
        "Main + Server Ledgers",
        "03_main_ledgers.png",
        ok && d_alice.find_text_contains("@bob"),
        t0,
        "Welcome view with federated phonebook populated",
    );

    // 4. Begin Private Chat modal (QR + URI)
    let t0 = Instant::now();
    d_alice.click_text("+ Begin Private Chat").await?;
    capture(
        &mut shots,
        &d_alice,
        "Begin Private Chat Modal",
        "04_begin_private_chat.png",
        matches!(d_alice.app.modal, Modal::BeginPrivateChat)
            && d_alice.app.my_contact_qr.is_some(),
        t0,
        "Personal contact URI + QR rendered",
    );
    d_alice.click_id("modal-close").await?;

    // Handshake Alice -> Bob and accept on Bob
    let bob_uri = d_bob.app.my_contact_uri.clone();
    d_alice
        .app
        .node
        .as_ref()
        .unwrap()
        .start_handshake_by_uri(&bob_uri, "Hi Bob, ready to test?")
        .await
        .map_err(|e| e.to_string())?;
    d_bob
        .wait_until(Duration::from_secs(10), "bob req", |d| !d.app.requests.is_empty())
        .await?;
    d_bob.click_text("Accept").await?;
    d_alice
        .wait_until(Duration::from_secs(10), "alice contact", |d| !d.app.contacts.is_empty())
        .await?;
    let dm_gid = d_alice.app.contacts[0].dm_group_id;
    let _ = d_alice.app.node.as_ref().unwrap().ping_all_contacts().await;
    d_alice.dispatch(Message::SelectDmContact(dm_gid)).await?;
    d_bob.dispatch(Message::SelectDmContact(dm_gid)).await?;

    // 5. Active DM Chat + Disappearing Timer + Image Attachment
    let t0 = Instant::now();
    d_alice
        .dispatch(Message::SetDisappearingTimer(DisappearingPreset::Mins5))
        .await?;
    d_alice
        .click_and_type_id("composer-input", "Encrypted hello from SilenceCord QA!", true)
        .await?;
    let img_path = temp_dir("rpt-media").join("sample.jpg");
    std::fs::write(&img_path, media_fixtures::make_jpeg_with_exif(240, 160))
        .map_err(|e| e.to_string())?;
    d_alice.platform.queue_attachment_pick(img_path);
    d_alice.click_id("composer-attach").await?;
    d_alice
        .wait_until(Duration::from_secs(10), "img decrypted or button visible", |d| {
            !d.app.decrypted_images.is_empty() || d.find_text_contains("Decrypt & View")
        })
        .await?;
    if d_alice.app.decrypted_images.is_empty() && d_alice.find_text("Decrypt & View") {
        d_alice.click_text("Decrypt & View").await?;
    }
    d_alice
        .wait_until(Duration::from_secs(10), "img decrypted", |d| {
            !d.app.decrypted_images.is_empty()
        })
        .await?;
    capture(
        &mut shots,
        &d_alice,
        "DM Chat + Encrypted Image",
        "05_dm_chat_media.png",
        d_alice.find_text_contains("Encrypted hello"),
        t0,
        "Active DM with decrypted image preview",
    );

    // 6. Image Lightbox Modal
    let t0 = Instant::now();
    let img_ptr = d_alice
        .app
        .messages
        .iter()
        .find_map(|m| match m.msg.content.unwrap_inner() {
            ChatContent::Text { attachments, .. } => attachments.first().cloned(),
            _ => None,
        })
        .ok_or_else(|| "missing image attachment ptr".to_string())?;
    d_alice.dispatch(Message::OpenImageLightbox(img_ptr)).await?;
    capture(
        &mut shots,
        &d_alice,
        "Image Lightbox Modal",
        "06_image_lightbox.png",
        matches!(d_alice.app.modal, Modal::ImageLightbox { .. }),
        t0,
        "Full decrypted image lightbox",
    );
    d_alice.click_id("modal-close").await?;

    // 7. Video Player Modal (when ffmpeg available)
    let ffmpeg_available = silence_media::InMemoryVideoPlayer::ffmpeg_available();
    if ffmpeg_available {
        let t0 = Instant::now();
        if let Some(mp4) = media_fixtures::make_test_mp4(2) {
            let vp = temp_dir("rpt-vid").join("clip.mp4");
            std::fs::write(&vp, mp4).map_err(|e| e.to_string())?;
            d_alice.platform.queue_attachment_pick(vp);
            d_alice.click_id("composer-attach").await?;
            d_bob
                .wait_for_text("▶ Play Encrypted", Duration::from_secs(15))
                .await?;
            d_bob.click_text("▶ Play Encrypted").await?;
            let ok = d_bob
                .wait_until(Duration::from_secs(15), "video frame", |d| {
                    d.app
                        .video_state
                        .as_ref()
                        .map(|v| v.current_frame.is_some())
                        .unwrap_or(false)
                })
                .await
                .is_ok();
            capture(
                &mut shots,
                &d_bob,
                "Video Player Modal",
                "07_video_player.png",
                ok,
                t0,
                "In-memory SCMF MP4 frame decoded & displayed",
            );
            d_bob.click_id("modal-close").await?;
        } else {
            warnings.push("ffmpeg present but failed to generate test MP4".into());
        }
    } else {
        warnings.push("ffmpeg not found on PATH — skipped 07_video_player.png".into());
    }

    // 8. Safety Number Modal
    let t0 = Instant::now();
    d_alice.click_id("btn-safety-number").await?;
    capture(
        &mut shots,
        &d_alice,
        "Safety Number Modal",
        "08_safety_number.png",
        matches!(d_alice.app.modal, Modal::SafetyNumber { .. }),
        t0,
        "Emoji/numeric verification fingerprint",
    );
    d_alice.click_id("modal-close").await?;

    // 9. Create Group Modal
    let t0 = Instant::now();
    d_alice.click_id("rail-add-group").await?;
    d_alice
        .click_and_type_id("group-name-input", "Alpha Squad", false)
        .await?;
    capture(
        &mut shots,
        &d_alice,
        "Create Group Modal",
        "09_create_group.png",
        matches!(d_alice.app.modal, Modal::CreateGroup { .. }),
        t0,
        "Off-Discord MLS group creator",
    );
    d_alice.click_text("Create Solo Group (Skip Invites)").await?;
    d_alice
        .wait_until(Duration::from_secs(10), "group created", |d| {
            d.app.groups.iter().any(|g| g.metadata.name == "Alpha Squad")
        })
        .await?;
    let squad_gid = d_alice
        .app
        .groups
        .iter()
        .find(|g| g.metadata.name == "Alpha Squad")
        .unwrap()
        .metadata
        .group_id;

    // 10. Group View + Invite QR Modal
    let t0 = Instant::now();
    d_alice.dispatch(Message::SelectGroupTab(squad_gid)).await?;
    d_alice
        .click_and_type_id("composer-input", "MLS group is live and encrypted!", true)
        .await?;
    d_alice.click_text("Invite Friends / Create Link").await?;
    d_alice.click_text("Generate Invite Link").await?;
    d_alice
        .wait_until(Duration::from_secs(5), "invite qr", |d| {
            d.app.generated_invite_qr.is_some()
        })
        .await?;
    capture(
        &mut shots,
        &d_alice,
        "Group Invite QR Modal",
        "10_group_invite_qr.png",
        matches!(d_alice.app.modal, Modal::GroupInvite { .. }),
        t0,
        "Custom silence://invite/... link + QR code",
    );
    d_alice.click_id("modal-close").await?;

    // 11. Settings Modal
    let t0 = Instant::now();
    d_alice.click_id("sidebar-settings").await?;
    capture(
        &mut shots,
        &d_alice,
        "Settings Modal",
        "11_settings_modal.png",
        matches!(d_alice.app.modal, Modal::Settings),
        t0,
        "Privacy, discoverability, multi-ledger & relay settings",
    );

    // 12. Connection Logs Modal
    let t0 = Instant::now();
    d_alice.click_text_contains("Connection Logs").await?;
    capture(
        &mut shots,
        &d_alice,
        "Connection Logs Modal",
        "12_connection_logs.png",
        matches!(d_alice.app.modal, Modal::ConnectionLogs),
        t0,
        "Live diagnostic connection log viewer",
    );
    d_alice.click_id("modal-close").await?;

    // 13. Compact 900x600 layout sanity check
    let t0 = Instant::now();
    d_alice.size = compact;
    d_alice.dispatch(Message::SelectDmsTab).await?;
    capture(
        &mut shots,
        &d_alice,
        "Main DM (Compact 900x600)",
        "13_compact_900x600.png",
        d_alice.find_text_contains("Encrypted hello"),
        t0,
        "Tight viewport rendering check",
    );

    let passed = shots.iter().all(|s| s.ok);
    let report = QaReport {
        passed,
        total_ms: start_all.elapsed().as_millis(),
        ffmpeg_available,
        screenshots: shots,
        warnings,
    };
    let report_path = out_dir.join("report.json");
    std::fs::write(
        &report_path,
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "\nReport written to {} ({} screenshot(s), passed={passed}, {}ms)",
        report_path.display(),
        report.screenshots.len(),
        report.total_ms
    );
    if !passed {
        return Err("one or more QA report checks failed".into());
    }
    Ok(())
}

async fn run_dummy_swarm(
    use_tor: bool,
    accounts: usize,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let count = accounts.clamp(1, 6);
    let names: Vec<String> = (1..=count).map(|i| format!("dummy_{i}")).collect();
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let root = data_dir.unwrap_or_else(|| temp_dir("interactive-swarm"));
    let mode = if use_tor {
        SwarmTransport::EmbeddedTor
    } else {
        SwarmTransport::LocalTcp
    };

    println!(
        "Starting SilenceCord dummy swarm ({mode:?}, {count} accounts) in {}…",
        root.display()
    );
    let mut swarm = DummySwarm::start(
        root,
        mode,
        "g_silencecord_qa",
        "SilenceCord Dummy QA",
        &name_refs,
    )
    .await?;
    swarm.spawn_all_auto_responders();

    println!("\n=== Dummy Swarm Ready ===");
    println!("Mock Discord OAuth: {}", swarm.discord.base_url());
    println!("Ledger Bot Address: {}", swarm.ledger_addr);
    println!("Auto-responder commands: /ping, /status, /send-image, /send-gif, /send-video, /create-group <name>");
    println!("\nAccounts:");
    for p in &swarm.peers {
        println!(
            "  @{} (id={})\n    addr: {}\n    uri:  {}",
            p.account.username, p.account.discord_id, p.my_address, p.my_contact_uri
        );
    }
    println!("\nPress Ctrl-C to stop the swarm.");
    tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn run_script(script_path: PathBuf) -> Result<(), String> {
    let raw = std::fs::read_to_string(&script_path).map_err(|e| e.to_string())?;
    let script: ScriptFile = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let size = script
        .size
        .map(|(w, h)| Size::new(w, h))
        .unwrap_or(Size::new(1240.0, 800.0));

    let discord = DummyDiscordServer::start().await.map_err(|e| e.to_string())?;
    discord.add_guild("g_script", "Script Guild").await;
    let user = script.login_dummy.unwrap_or_else(|| "alice".into());
    let acc = DummyAccount::preset(&user, &["g_script"]);
    discord.add_account(acc).await;

    let platform = TestPlatform::new();
    platform.set_dummy_oauth(discord.endpoints(), &user);
    let mut driver = AppDriver::boot(
        make_test_config(temp_dir("script"), Arc::clone(&platform), vec![]),
        platform,
        size,
    )
    .await?;

    let mut outputs = Vec::new();
    for (idx, step) in script.steps.into_iter().enumerate() {
        let out = match step {
            ScriptStep::ClickId { id } => {
                driver.click_id(&id).await?;
                serde_json::json!({ "step": idx, "op": "click_id", "id": id, "ok": true })
            }
            ScriptStep::ClickText { text } => {
                driver.click_text(&text).await?;
                serde_json::json!({ "step": idx, "op": "click_text", "text": text, "ok": true })
            }
            ScriptStep::ClickTextContains { needle } => {
                driver.click_text_contains(&needle).await?;
                serde_json::json!({ "step": idx, "op": "click_text_contains", "needle": needle, "ok": true })
            }
            ScriptStep::TypeId { id, text, enter } => {
                driver.click_and_type_id(&id, &text, enter).await?;
                serde_json::json!({ "step": idx, "op": "type_id", "id": id, "ok": true })
            }
            ScriptStep::WaitText { needle, timeout_ms } => {
                driver
                    .wait_for_text(&needle, Duration::from_millis(timeout_ms))
                    .await?;
                serde_json::json!({ "step": idx, "op": "wait_text", "needle": needle, "ok": true })
            }
            ScriptStep::Tick { count } => {
                for _ in 0..count {
                    driver.tick().await?;
                }
                serde_json::json!({ "step": idx, "op": "tick", "count": count, "ok": true })
            }
            ScriptStep::Screenshot { path } => {
                let p = PathBuf::from(&path);
                driver.save_screenshot(&p)?;
                serde_json::json!({ "step": idx, "op": "screenshot", "path": path, "ok": true })
            }
            ScriptStep::Dump => {
                serde_json::json!({ "step": idx, "op": "dump", "state": driver.dump_state_json() })
            }
        };
        outputs.push(out);
    }

    println!("{}", serde_json::to_string_pretty(&outputs).unwrap());
    Ok(())
}
