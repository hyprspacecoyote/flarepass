#!/bin/bash
# Flarepass iOS — build an unsigned IPA for Flare Store sideloading.
# Copies the timestamped IPA to ~/Desktop and iCloud Drive > build-flarepass.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ ! -d "$PROJECT_DIR/Flarepass.xcodeproj" ]; then
  echo "Flarepass.xcodeproj not yet generated (v0.1 ships verified SwiftPM FlarepassShared + App/AutoFill sources)."
  echo "Running swift test on FlarepassShared instead..."
  (cd "$PROJECT_DIR" && ./build-core.sh && swift test)
  exit 0
fi

DERIVED="/tmp/flarepass-ios-release"
"$PROJECT_DIR/build-core.sh"
VERSION="0.1"
STAMP="$(date +%Y%m%d-%H%M)"
NAME="Flarepass-${VERSION}-${STAMP}.ipa"
IPA="$HOME/Desktop/$NAME"

rm -rf "$DERIVED"
/usr/bin/xcodebuild \
  -project "$PROJECT_DIR/Flarepass.xcodeproj" \
  -scheme "Flarepass" \
  -configuration Release \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "$DERIVED" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="" \
  build

APP="$DERIVED/Build/Products/Release-iphoneos/Flarepass.app"
for ext in "$APP"/PlugIns/*.appex; do
  [ -d "$ext" ] && /usr/bin/codesign --force --sign - --entitlements "$PROJECT_DIR/Config/Extension.entitlements" "$ext"
done
/usr/bin/codesign --force --sign - --entitlements "$PROJECT_DIR/Config/App.entitlements" "$APP"

WORK="$(mktemp -d)"
mkdir -p "$WORK/Payload"
cp -R "$APP" "$WORK/Payload/"
(cd "$WORK" && /usr/bin/zip -qr "$IPA" Payload)
rm -rf "$WORK"

ICLOUD="$HOME/Library/Mobile Documents/com~apple~CloudDocs/build-flarepass"
mkdir -p "$ICLOUD"
cp "$IPA" "$ICLOUD/$NAME"
echo "Packaged: $ICLOUD/$NAME"
