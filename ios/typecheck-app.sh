#!/bin/bash
# Type-checks the iOS app and AutoFill extension sources (no Xcode project yet) against the
# FlarepassShared package built for the iOS simulator.
set -euo pipefail
IOS_DIR="$(cd "$(dirname "$0")" && pwd)"
DERIVED="${TMPDIR:-/tmp}/flarepass-ios-typecheck"
cd "$IOS_DIR"
LOG="$DERIVED.log"
if ! xcodebuild -quiet -scheme FlarepassShared -destination 'generic/platform=iOS Simulator' -derivedDataPath "$DERIVED" ARCHS=arm64 build >"$LOG" 2>&1; then
  cat "$LOG"
  exit 1
fi
# Xcode's simulator-placeholder chatter is noise; anything else (a warning) is shown.
grep -v -E 'IDERunDestination|IDESchemeActionsInvocationRecord' "$LOG" || true
PRODUCTS="$DERIVED/Build/Products/Debug-iphonesimulator"
SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
check() { xcrun swiftc -typecheck -sdk "$SDK" -target arm64-apple-ios18.0-simulator -I "$PRODUCTS" -I CoreFFI/headers "$@"; }
check -parse-as-library App/VaultWorkerApp.swift
check AutoFillExtension/CredentialProviderViewController.swift
echo "iOS app and AutoFill extension type-check against FlarepassShared."
