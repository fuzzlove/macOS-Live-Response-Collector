#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

APP_DIR="MLRC.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"
VERSION="$(cat VERSION)"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

./scripts/generate_icon.sh

swiftc Sources/MLRCGui/main.swift -o "$MACOS_DIR/MLRC"
cp mlrc.py "$RESOURCES_DIR/mlrc.py"
cp resources/icon/MLRC.icns "$RESOURCES_DIR/MLRC.icns"
cp resources/icon/icon_1024.png "$RESOURCES_DIR/MLRC-AppIcon-1024-transparent.png"
cp -R resources/icon/MLRC.iconset "$RESOURCES_DIR/MLRC.iconset"

cat > "$CONTENTS_DIR/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>MLRC</string>
  <key>CFBundleIdentifier</key>
  <string>local.mlrc.gui</string>
  <key>CFBundleName</key>
  <string>MLRC</string>
  <key>CFBundleDisplayName</key>
  <string>MLRC</string>
  <key>CFBundleIconFile</key>
  <string>MLRC</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$VERSION</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

test -f "$RESOURCES_DIR/MLRC.icns"
printf 'Built %s\n' "$(pwd)/$APP_DIR"
printf 'Installed app icon: %s\n' "$(pwd)/$RESOURCES_DIR/MLRC.icns"
