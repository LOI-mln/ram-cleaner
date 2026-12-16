#!/bin/zsh
# Compile RAMCleaner.swift et crée "RAM Cleaner.app" à côté de ce script.
set -euo pipefail
cd "$(dirname "$0")"

APP="RAM Cleaner.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"

swiftc -O -swift-version 5 -parse-as-library RAMCleaner.swift -o "$APP/Contents/MacOS/RAMCleaner"

cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>RAM Cleaner</string>
    <key>CFBundleDisplayName</key><string>RAM Cleaner</string>
    <key>CFBundleIdentifier</key><string>local.ramcleaner</string>
    <key>CFBundleExecutable</key><string>RAMCleaner</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>LSUIElement</key><true/>
</dict>
</plist>
EOF

codesign --force --sign - "$APP"
echo "OK : $APP"
