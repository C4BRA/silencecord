#!/usr/bin/env bash
set -euo pipefail

RUN_TOR=0
if [[ "${1:-}" == "--tor" ]]; then
  RUN_TOR=1
fi

echo "==> Running full Rust workspace test suite (includes headless UI & E2E tests)…"
cargo test --workspace

echo "==> Generating visual QA screenshot gallery & report.json…"
cargo run -p silencecord-qa -- report --out-dir target/qa-report

if [[ "$RUN_TOR" -eq 1 ]]; then
  echo "==> Running live Tor dummy-account swarm test (connects to real Tor network)…"
  cargo test -p silencecord-qa --test live_tor_dummy_swarm -- --ignored --nocapture
fi

echo "==> QA complete. Inspect target/qa-report/report.json and target/qa-report/*.png"
