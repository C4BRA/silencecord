use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use silencecord_client::platform::RealPlatform;
use silencecord_client::state::{self, AppConfig};

/// SilenceCord — Zero-touch E2EE messaging, media & groups over Embedded Tor.
#[derive(Parser, Debug, Clone)]
#[command(name = "silencecord-client", version, about)]
struct Cli {
    /// Override local encrypted profile data directory (useful for running two instances side-by-side).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Development-only identity handle (skips Discord OAuth2 exclusively for local multi-peer testing).
    #[arg(long)]
    dev_identity: Option<String>,

    /// Transport mode: `tor` (default, embedded Arti v3 .onion) or `local` (localhost TCP for testing).
    #[arg(long, default_value = "tor")]
    dev_transport: String,

    /// TCP listen port when using `--dev-transport local` (0 = auto-assign).
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// Loopback callback port for official Discord OAuth2 PKCE login.
    #[arg(long, default_value_t = silence_net::DEFAULT_OAUTH_PORT)]
    oauth_port: u16,

    /// SilenceCord Ledger Bot address(es) (`<id>.onion:9444`, repeatable or comma-separated).
    #[arg(
        long = "ledger-addr",
        env = "SILENCECORD_LEDGER_ADDR",
        value_delimiter = ','
    )]
    ledger_addrs: Vec<String>,

    /// Optional Discord Application Client ID override (skips typing it in the login UI).
    #[arg(long, env = "SILENCECORD_DISCORD_CLIENT_ID")]
    dev_client_id: Option<String>,

    /// Force the mandatory on-launch update check even in debug builds (for testing).
    #[arg(long)]
    force_update_check: bool,

    /// Override release manifest URL (defaults to official GitHub Releases CDN).
    #[arg(long)]
    update_manifest_url: Option<String>,

    /// Override Ed25519 release signing public key (debug builds only).
    #[arg(long)]
    update_pubkey: Option<String>,
}

fn main() -> iced::Result {
    silence_net::updater::cleanup_old_binary();
    silence_net::init_tls_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,arti=warn,tor_proto=warn")),
        )
        .init();

    let cli = Cli::parse();
    let default_dir = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("silencecord");
    let data_dir = cli.data_dir.unwrap_or(default_dir);

    let mut ledger_addrs: Vec<String> = Vec::new();
    for raw in cli.ledger_addrs {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !ledger_addrs.iter().any(|a| a == trimmed) {
            ledger_addrs.push(trimmed.to_string());
        }
    }
    if let Some(default_addr) = silence_net::DEFAULT_LEDGER_ADDR {
        let trimmed = default_addr.trim();
        if !trimmed.is_empty() && !ledger_addrs.iter().any(|a| a == trimmed) {
            ledger_addrs.insert(0, trimmed.to_string());
        }
    }

    let baked_pubkey = silence_net::updater::DEFAULT_RELEASE_PUBKEY_HEX
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Release builds NEVER accept an external --update-pubkey override so updates cannot be hijacked.
    let update_pubkey = if cfg!(debug_assertions) {
        cli.update_pubkey.or(baked_pubkey.clone())
    } else {
        baked_pubkey.clone()
    };
    let enforce_updates = if cfg!(debug_assertions) {
        cli.force_update_check
    } else {
        baked_pubkey.is_some() || cli.force_update_check
    };
    let update_manifest_url = cli
        .update_manifest_url
        .unwrap_or_else(|| silence_net::updater::DEFAULT_MANIFEST_URL.to_string());

    let cfg = AppConfig {
        data_dir,
        dev_identity: cli.dev_identity,
        use_local_transport: cli.dev_transport.eq_ignore_ascii_case("local"),
        local_port: cli.port,
        oauth_port: cli.oauth_port,
        env_client_id: cli
            .dev_client_id
            .or_else(|| std::env::var("SILENCECORD_DISCORD_CLIENT_ID").ok())
            .or_else(|| silence_net::DEFAULT_DISCORD_CLIENT_ID.map(str::to_string)),
        ledger_addrs,
        env_official_invite: std::env::var("SILENCECORD_OFFICIAL_INVITE")
            .ok()
            .or_else(|| silence_net::DEFAULT_OFFICIAL_SERVER_INVITE.map(str::to_string)),
        enforce_updates,
        update_manifest_url,
        update_pubkey,
        disable_default_relays: false,
        platform: Arc::new(RealPlatform),
    };

    iced::application(
        move || state::AppState::boot(cfg.clone()),
        state::AppState::update,
        state::AppState::view,
    )
    .title(state::AppState::title)
    .theme(state::AppState::theme)
    .subscription(state::AppState::subscription)
    .window_size((1240.0, 800.0))
    .run()
}
