#!/bin/bash
# Builds flarepass-core (bindings/ffi) for Swift: CoreFFI/FlarepassCoreFFI.xcframework (macOS, iOS,
# iOS simulator static libraries) plus the generated Swift bindings in CoreFFI/Swift/. Both are
# git-ignored build products; Package.swift links them as the FlarepassCoreFFI target.
set -euo pipefail

IOS_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$IOS_DIR/.." && pwd)"
OUT="$IOS_DIR/CoreFFI"
# Prefer rustup's toolchains (which carry the Apple cross targets) over a Homebrew rustc.
for d in /usr/local/opt/rustup/bin /opt/homebrew/opt/rustup/bin "$HOME/.cargo/bin"; do
  [ -d "$d" ] && PATH="$d:$PATH"
done
TARGETS=(aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim)
PROFILE="${FLAREPASS_FFI_PROFILE:-release}"

cd "$REPO"
for t in "${TARGETS[@]}"; do
  IPHONEOS_DEPLOYMENT_TARGET=18.0 MACOSX_DEPLOYMENT_TARGET=15.0 \
    cargo build --quiet -p flarepass-ffi --lib --profile "$PROFILE" --target "$t"
done

rm -rf "$OUT" && mkdir -p "$OUT/Swift" "$OUT/headers"
cargo run --quiet -p flarepass-ffi --bin uniffi-bindgen -- generate \
  --library "target/aarch64-apple-darwin/$PROFILE/libflarepass_ffi.a" --language swift --out-dir "$OUT/gen"
mv "$OUT/gen/"*.swift "$OUT/Swift/"
mv "$OUT/gen/"*.h "$OUT/headers/"
mv "$OUT/gen/"*.modulemap "$OUT/headers/module.modulemap"
rm -rf "$OUT/gen"

args=()
for t in "${TARGETS[@]}"; do
  args+=(-library "target/$t/$PROFILE/libflarepass_ffi.a" -headers "$OUT/headers")
done
xcodebuild -create-xcframework "${args[@]}" -output "$OUT/FlarepassCoreFFI.xcframework" >/dev/null
echo "Built $OUT/FlarepassCoreFFI.xcframework"
