use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use silence_protocol::DiscordGuildInfo;
use silencecord_bot::discord_bot::{build_bot_invite_url, DiscordBotApi};
use silencecord_bot::server::{
    DiscordGuildBackend, GuildBackend, LedgerServer, LedgerServerConfig, MockGuildBackend,
};

#[derive(Parser, Debug)]
#[command(
    name = "silencecord-bot",
    about = "Headless SilenceCord federated Discord ledger bot (Tor v3 .onion directory server)"
)]
struct Cli {
    /// Official Discord Bot Token (never logged).
    #[arg(long, env = "SILENCECORD_BOT_TOKEN")]
    bot_token: Option<String>,

    /// Official SilenceCord Discord Server ID (optional).
    #[arg(long, env = "SILENCECORD_OFFICIAL_GUILD_ID")]
    official_guild_id: Option<String>,

    /// Invite URL for the Official SilenceCord Discord Server (e.g. https://discord.gg/...).
    #[arg(long, env = "SILENCECORD_OFFICIAL_INVITE")]
    official_invite_url: Option<String>,

    /// Persistent data directory for bot attestation keys, ledger cache, and Tor state.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Also listen on a local TCP port (127.0.0.1:<PORT>) for local development/testing.
    #[arg(long)]
    local_port: Option<u16>,

    /// Disable embedded Tor v3 .onion service (use together with --local-port for local dev).
    #[arg(long)]
    no_tor: bool,

    /// Enable mock guild mode (`DevRegisterMock`) without requiring a real Discord Bot Token.
    #[arg(long)]
    dev_mock_guild: bool,
}

fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("silencecord-bot")
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tor_hsservice=warn")),
        )
        .init();

    silence_net::init_tls_provider();
    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    // Non-blocking startup update check notice (bot never mutates itself inside Docker/systemd).
    if let Some(pubkey) = silence_net::updater::DEFAULT_RELEASE_PUBKEY_HEX
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pubkey_owned = pubkey.to_string();
        tokio::spawn(async move {
            match silence_net::updater::check_for_update(
                silence_net::updater::DEFAULT_MANIFEST_URL,
                &pubkey_owned,
                env!("CARGO_PKG_VERSION"),
                silence_net::updater::current_target_key(),
            )
            .await
            {
                Ok(silence_net::updater::UpdateCheckResult::UpdateAvailable {
                    current_version,
                    latest_version,
                    ..
                }) => {
                    tracing::warn!(
                        "A newer SilenceCord release is available: v{latest_version} (running v{current_version}). Update silencecord-bot when convenient."
                    );
                }
                Ok(silence_net::updater::UpdateCheckResult::UpToDate { latest_version, .. }) => {
                    tracing::info!("silencecord-bot is up to date (v{latest_version})");
                }
                Err(e) => {
                    tracing::debug!("Startup update check skipped: {e}");
                }
            }
        });
    }

    let (backend, discord_api, bot_user_id, bot_invite_url): (
        Arc<dyn GuildBackend>,
        Option<Arc<DiscordBotApi>>,
        Option<String>,
        Option<String>,
    ) = if let Some(token) = cli.bot_token.filter(|t| !t.trim().is_empty()) {
        let api = Arc::new(DiscordBotApi::new(token));
        let me = match api.fetch_bot_user().await {
            Ok(u) => u,
            Err(e) => {
                eprintln!("Failed to authenticate Discord bot token: {e}");
                std::process::exit(1);
            }
        };
        let invite_url = build_bot_invite_url(&me.id);
        println!("Authenticated as Discord Bot @{} (id={})", me.username, me.id);
        println!("1-click Add Bot to Server URL:\n  {invite_url}\n");

        if let Err(e) = api.register_slash_commands(&me.id).await {
            tracing::warn!("Failed to register /ledger-status slash command: {e}");
        }

        let backend = Arc::new(DiscordGuildBackend::new(Arc::clone(&api), me.id.clone()));
        (backend, Some(api), Some(me.id), Some(invite_url))
    } else if cli.dev_mock_guild {
        let mock = Arc::new(MockGuildBackend::new());
        mock.add_guild(DiscordGuildInfo {
            id: cli
                .official_guild_id
                .clone()
                .unwrap_or_else(|| "dev-guild".into()),
            name: "SilenceCord Dev Server".into(),
            icon_hash: None,
        })
        .await;
        println!("Running in --dev-mock-guild mode (no Discord Bot Token required).");
        (mock, None, None, None)
    } else {
        eprintln!(
            "Error: Provide --bot-token / SILENCECORD_BOT_TOKEN, or pass --dev-mock-guild for local testing."
        );
        std::process::exit(2);
    };

    let config = LedgerServerConfig {
        data_dir: data_dir.clone(),
        official_guild_id: cli.official_guild_id,
        official_server_invite: cli.official_invite_url,
        bot_invite_url,
        dev_mock_guild: cli.dev_mock_guild,
    };

    let server = match LedgerServer::new(config, backend) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to initialize LedgerServer: {e}");
            std::process::exit(1);
        }
    };

    if let (Some(api), Some(uid)) = (discord_api.as_ref(), bot_user_id.as_deref()) {
        server.hydrate_from_discord(api, uid).await;
    }

    println!(
        "Bot attestation pubkey fingerprint: {}",
        server.bot_pubkey().short_id()
    );
    println!("Data directory: {}", data_dir.display());

    let mut advertised_addr = String::new();
    if let Some(port) = cli.local_port {
        match server.serve_tcp(port).await {
            Ok(addr) => {
                println!("Listening locally on {addr}");
                advertised_addr = addr.to_string();
            }
            Err(e) => {
                eprintln!("Failed to bind local TCP port {port}: {e}");
                std::process::exit(1);
            }
        }
    }

    let _tor_guard = if !cli.no_tor {
        println!("Bootstrapping embedded Tor v3 Onion Service for ledger…");
        match server.serve_tor(&data_dir).await {
            Ok((onion_addr, client, hs)) => {
                println!("\n=== SilenceCord Ledger Bot Ready ===");
                println!("Ledger Onion Address: {onion_addr}");
                println!(
                    "Connect client with:\n  silencecord-client --ledger-addr {onion_addr}\n"
                );
                advertised_addr = onion_addr;
                Some((client, hs))
            }
            Err(e) => {
                eprintln!("Failed to launch Tor ledger onion service: {e}");
                std::process::exit(1);
            }
        }
    } else {
        println!("\n=== SilenceCord Ledger Bot Ready (no-tor mode) ===");
        if !advertised_addr.is_empty() {
            println!(
                "Connect client with:\n  silencecord-client --ledger-addr {advertised_addr}\n"
            );
        }
        None
    };

    if let Some(api) = discord_api {
        let srv_stats = Arc::clone(&server);
        api.spawn_gateway_loop(advertised_addr, Arc::new(move || srv_stats.stats()));
    }

    let _ = tokio::signal::ctrl_c().await;
    println!("Shutting down silencecord-bot.");
}
