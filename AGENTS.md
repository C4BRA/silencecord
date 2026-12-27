# Agentic Testing & QA Guide (`silencecord-qa`)

Before asking the user to manually test SilenceCord changes, run the automated QA suite and inspect the rendered UI screenshots.

## Standard Pre-Handoff Verification

```bash
./scripts/qa.sh
```

This runs:
1. `cargo test --workspace` — unit tests plus `silencecord-qa/tests/e2e_ui_suite.rs` (headless `iced_test` driving the real `AppState::view()` + `Task` runtime across multiple dummy Discord accounts, mock OAuth2 PKCE S256, Ed25519 mock auto-updater, federated ledger bots, EXIF stripping, animated GIFs, resumable `MediaStreamReq`, `ffmpeg` video player modal, MLS 3-way groups, and restart persistence).
2. `cargo run -p silencecord-qa -- report --out-dir target/qa-report` — renders every screen and modal to `target/qa-report/*.png` (via pure-CPU `tiny-skia`) and writes `target/qa-report/report.json`.

After running, read `target/qa-report/report.json` and visually inspect relevant PNGs in `target/qa-report/` using `read_file` to catch layout clipping, contrast issues, missing elements, or unreadable QR codes.

## Live Tor Dummy Account Swarm (No Real Discord Accounts Needed)

- **Automated live-Tor E2E test** (boots a real Tor v3 `.onion:9444` ledger bot + 3 dummy accounts on `.onion:9443`):
  ```bash
  ./scripts/qa.sh --tor
  # or directly:
  cargo test -p silencecord-qa --test live_tor_dummy_swarm -- --ignored --nocapture
  ```
- **Interactive dummy swarm** (keeps autonomous peer responders alive for manual/agent testing):
  ```bash
  cargo run -p silencecord-qa -- dummy-swarm --local --accounts 3
  cargo run -p silencecord-qa -- dummy-swarm --tor --accounts 3
  ```
  Autonomous dummy peers auto-accept handshakes and respond to `/ping`, `/status`, `/send-image`, `/send-gif`, `/send-video`, `/create-group <name>`, and echo messages (with loop protection).

## Ad-Hoc Scripted UI Runs

Run custom UI step sequences via JSON:

```bash
cargo run -p silencecord-qa -- run-script path/to/scenario.json
```

Supported `op`s: `click_id`, `click_text`, `click_text_contains`, `type_id`, `wait_text`, `tick`, `screenshot`, `dump`.
