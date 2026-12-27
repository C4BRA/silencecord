# SilenceCord

Pure-Rust, cross-platform, two-layered encrypted messaging, media, and off-Discord group client built on **embedded Tor (`arti`)**, **MLS (RFC 9420)**, and **federated Discord Ledger Bots**.

## Download & Install (`silencecord-client`)

### Pre-built Binaries (Recommended)
Download the latest release for your OS from [GitHub Releases](https://github.com/C4BRA/silencecord/releases/latest):
- **macOS (Apple Silicon):** `silencecord-client-macos-arm64.tar.gz`
- **Windows (x86_64):** `silencecord-client-windows-x86_64.zip`
- **Linux (x86_64):** `silencecord-client-linux-x86_64.tar.gz`

Extract and launch the app, then click **Continue with Discord**. Official builds come pre-configured with the official SilenceCord Ledger Bot so there are no CLI flags or setup steps required.

### Install via Cargo
```bash
cargo install --git https://github.com/C4BRA/silencecord.git silencecord-client
```
*(Linux requires `libgtk-3-dev libxkbcommon-dev libwayland-dev libfontconfig1-dev pkg-config`; macOS and Windows require no extra system libraries.)*

---

## Zero-KYC Federated Ledgers (Why No Bot Needs Verification)

Discord caps **unverified bots** at 100 servers, and scaling past 100 servers requires identity verification. SilenceCord avoids that completely:

- **Official OAuth2 sign-in has no 100-server cap:** Standard `identify guilds` PKCE login works without ID verification.
- **Official SilenceCord Bot:** Hosts the phonebook for the Official SilenceCord Server (can stay **Public Bot = OFF**).
- **Community-Hosted Ledgers:** Anyone can run their own free, unverified `silencecord-bot` for their own server or friend group (up to 100 servers, zero KYC). Each bot serves its own `<community>.onion:9444` directory over Tor.
- **Multi-Ledger Support:** A single `silencecord-client` connects to the official ledger **and** any number of community bots simultaneously. Open **Settings → Server Ledgers**, paste a community bot's `.onion:9444` address (from `/ledger-status` in that server), and click **Add & Verify** — phonebooks merge cleanly under **SERVER LEDGERS** in the sidebar.

### Security & Privacy Properties
- **Isolated per-server phonebooks:** Only current members of a Discord server can discover SilenceCord users in that server's ledger.
- **Auto-discoverable by default + Post-Handshake Only:** Uncheck **Auto-discoverable in shared server ledgers** in **Settings** to unregister immediately across all configured ledger bots.
- **Live P2P Presence (Zero Leakage to Discord):** Paired contacts show live **Online / Offline** dots via signed peer-to-peer Tor `PresencePing` / `PresencePong` packets. Toggle **Appear Offline** in Settings to suppress replies and pings.
- **Zero plaintext on disk:** AEAD-encrypted bundled SQLite (`XChaCha20-Poly1305`), ciphertext-only `.scmf` media blobs, pure-Rust EXIF stripping, and in-memory `ffmpeg` video piping (`pipe:0`).

---

## Workspace Layout

```text
silencecord/
├── Cargo.toml                  # Shared Cargo workspace
├── silencecord-client/         # Cross-platform desktop app (iced 0.14)
├── silencecord-bot/            # Headless Discord Ledger Bot (zero GUI deps, Tor v3 .onion:9444)
│   ├── Dockerfile
│   └── silencecord-bot.service.example
└── crates/
    ├── silence-crypto/         # Ed25519/X25519 identity, sealed sender, SCMF AEAD, OpenMLS 0.10
    ├── silence-protocol/       # postcard + Deflate wire format, DAG/HLC, ledger & presence types
    ├── silence-storage/        # AEAD-encrypted bundled SQLite with automatic profile migrations
    ├── silence-media/          # Pure-Rust EXIF strip, GIF animation, OpenGraph embeds, ffmpeg pipe:0
    └── silence-net/            # Official Discord OAuth2 PKCE, Arti Tor, blind relays, ledger client
```

---

## Self-Hosting a Community `silencecord-bot`

Anyone can host a ledger bot for their own Discord server in ~5 minutes — no GPU, no domain name, no open ports required (it exposes a Tor v3 `.onion:9444` address).

### 1. Create a Free Discord App & Bot
1. Open the [Discord Developer Portal](https://discord.com/developers/applications) and create an application.
2. Under **Bot**: create the bot user and copy its **Bot Token** (keep it secret).
   - No privileged Gateway intents are needed (`silencecord-bot` uses the non-privileged `GUILDS` intent only).
   - For a private/community bot, leave **Public Bot = OFF** (or turn it **ON** to let friends invite it up to 100 servers).
3. Invite it to your server using the URL printed on startup (minimal permission bitmask `268512272`: `MANAGE_CHANNELS`, `VIEW_CHANNEL`, `SEND_MESSAGES`, `MANAGE_MESSAGES`, `READ_MESSAGE_HISTORY`, `MANAGE_ROLES`), which creates a read-only `#silence-ledger` channel and registers `/ledger-status`.

### 2. Run `silencecord-bot`

**Option A — Pre-built Binary or Source**
```bash
export SILENCECORD_BOT_TOKEN='your_bot_token_here'
# Optional:
export SILENCECORD_OFFICIAL_GUILD_ID='your_server_id'
export SILENCECORD_OFFICIAL_INVITE='https://discord.gg/your_invite'

cargo run --release -p silencecord-bot
```
Save the `--data-dir` (default: OS data dir `/ silencecord-bot`) so your `.onion:9444` address persists across restarts.

**Option B — Docker**
```bash
docker build -f silencecord-bot/Dockerfile -t silencecord-bot .
docker run -d --restart unless-stopped \
  --name silencecord-bot \
  -e SILENCECORD_BOT_TOKEN='your_bot_token_here' \
  -v silencecord-bot-data:/data \
  silencecord-bot
docker logs -f silencecord-bot
```

**Option C — systemd (Linux VPS / Raspberry Pi)**
Copy the `silencecord-bot` binary to `/usr/local/bin/silencecord-bot`, copy [silencecord-bot.service.example](silencecord-bot/silencecord-bot.service.example) to `/etc/systemd/system/silencecord-bot.service`, create `/etc/silencecord-bot.env` (`chmod 600`), and enable it:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now silencecord-bot
sudo journalctl -u silencecord-bot -f
```

Share the printed `<bot-id>.onion:9444` address with your server (or let members run `/ledger-status` in Discord) so they can paste it under **Settings → Server Ledgers → Add & Verify**.

### Local Dev Mode (No Discord Token or Tor Required)
```bash
cargo run -p silencecord-bot -- --dev-mock-guild --no-tor --local-port 9444
cargo run -p silencecord-client -- --data-dir /tmp/sc-alice --dev-identity alice --dev-transport local --ledger-addr 127.0.0.1:9444
cargo run -p silencecord-client -- --data-dir /tmp/sc-bob   --dev-identity bob   --dev-transport local --ledger-addr 127.0.0.1:9444
```

---

## Mandatory Signed Auto-Updates

Every official release binary of `silencecord-client` checks for updates **on launch over direct HTTPS** (hard-blocking launch until the check succeeds, and re-checking every 6 hours while running). There is no opt-out toggle in release builds so every client stays on the same MLS/Tor protocol and receives security fixes immediately.

- Fetches `release-manifest.json` + `.sig` directly from GitHub Releases CDN (no 60/hr `api.github.com` limit).
- Verifies the **Ed25519 signature** against the compiled-in public key before parsing the manifest, then verifies the archive's **SHA-256 hash** before atomically replacing and relaunching the binary.
- Local debug builds (`cargo run`) skip mandatory updates automatically unless `--force-update-check` is passed.
- `silencecord-bot` performs a non-blocking startup check and logs a warning if a newer release exists (never mutating itself inside Docker/systemd).

---

## Maintainer Release Guide (GitHub Actions)

The release workflow ([.github/workflows/release.yml](.github/workflows/release.yml)) automatically builds **macOS (arm64)**, **Linux (x86_64)**, and **Windows (x86_64)** client binaries plus headless Linux/macOS bot binaries and signs `release-manifest.json` whenever you push a `v*` tag.

### 1. Generate Your Ed25519 Release Signing Keypair (One-Time)
```bash
cargo run -p silence-net --bin release-sign -- keygen
```
Save an offline backup of the printed `SILENCECORD_RELEASE_SIGNING_KEY`.

### 2. Configure GitHub Actions Secret & Variables
In **GitHub → Settings → Secrets and variables → Actions**:
- **Secret** (keep private):
  - `SILENCECORD_RELEASE_SIGNING_KEY` — 64-hex Ed25519 signing seed from `keygen`
- **Variables** (public defaults baked into binaries — never put `SILENCECORD_BOT_TOKEN` here):
  - `SILENCECORD_RELEASE_PUBKEY` — 64-hex Ed25519 public key from `keygen`
  - `SILENCECORD_DEFAULT_CLIENT_ID` — your official Discord App OAuth2 Client ID (with `http://127.0.0.1:48123/callback` configured under OAuth2 → Redirects and **Public Client** enabled)
  - `SILENCECORD_DEFAULT_LEDGER_ADDR` — your official bot's `<id>.onion:9444` address
  - `SILENCECORD_OFFICIAL_INVITE` — invite link for the Official SilenceCord Server (`https://discord.gg/...`)

### 3. Tag & Publish
```bash
git tag v0.1.0
git push --tags
```

---

## Tests & Diagnostics

```bash
cargo test --workspace
```
Inside `silencecord-client`, open **Settings → Connection Logs** (or click the bottom status bar / rail shield dot) to monitor live Tor bootstrap progress, onion service state, blind relay polls, and `[Ledger]` sync events.
