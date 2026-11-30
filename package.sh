#!/usr/bin/env bash
set -euo pipefail

# Build zero-dependency end-user release artifacts into dist-release/
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/dist-release"
ARCH="$(uname -m)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"

rm -rf "$OUT"
mkdir -p "$OUT"

echo "==> 1/3 Packaging Chrome & Firefox/Zen extensions"
(cd "$ROOT/extension" && npm ci --no-audit --no-fund && npm run build)
(cd "$ROOT/extension/dist/chrome" && zip -qr "$OUT/flarepass-chrome.zip" .)
(cd "$ROOT/extension/dist/firefox" && zip -qr "$OUT/flarepass-firefox.zip" .)

echo "==> 2/3 Packaging Flarepass CLI / SSH Agent / MCP binary"
(cd "$ROOT" && cargo build --release --bin flarepass)
tar -czf "$OUT/flarepass-cli-${OS}-${ARCH}.tar.gz" -C "$ROOT/target/release" flarepass

echo "==> 3/3 Packaging Desktop App (if Tauri CLI is available)"
if [[ "${SKIP_DESKTOP:-0}" != "1" ]]; then
  (cd "$ROOT/desktop" && npm ci --no-audit --no-fund && npm run tauri:build)
  find "$ROOT/target/release/bundle" -maxdepth 3 \( -name "*.dmg" -o -name "*.msi" -o -name "*.exe" -o -name "*.deb" -o -name "*.AppImage" \) -exec cp {} "$OUT/" \; 2>/dev/null || true
fi

echo "==> Release artifacts ready in $OUT:"
ls -lh "$OUT"
