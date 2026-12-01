#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Prefer rustup's toolchains (wasm32 and Apple cross targets) over a Homebrew or system rustc.
for d in /usr/local/opt/rustup/bin /opt/homebrew/opt/rustup/bin "$HOME/.cargo/bin"; do
  if [ -d "$d" ]; then PATH="$d:$PATH"; fi
done
export PATH

echo "==> 1/5 Checking Flarepass Rust workspace (core + mcp + desktop/src-tauri)"
(cd "$ROOT_DIR" && cargo test --workspace)

echo "==> 2/5 Checking Flarepass/worker (Cloudflare Worker + D1)"
(cd "$ROOT_DIR/worker" && npm run typecheck && npm test)

echo "==> 3/5 Checking Flarepass/extension (Chrome + Firefox/Zen MV3)"
(cd "$ROOT_DIR/extension" && npm run typecheck && npm test && npm run build)

echo "==> 4/5 Checking Flarepass/desktop (Tauri v2 frontend)"
(cd "$ROOT_DIR/desktop" && npm run typecheck && npm run build)

echo "==> 5/5 Checking Flarepass/ios (Swift package over flarepass-core via UniFFI)"
(cd "$ROOT_DIR/ios" && ./build-core.sh && swift test && ./typecheck-app.sh)

echo "==> All Flarepass checks passed."
