#!/bin/zsh
# Compile RAMCleaner.swift et crée "RAM Cleaner.app" à côté de ce script.
set -euo pipefail
cd "$(dirname "$0")"

APP="RAM Cleaner.app"
BIN="$APP/Contents/MacOS/RAMCleaner"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

swiftc -O -swift-version 5 -parse-as-library RAMCleaner.swift -o "$BIN"

# Icône : dessinée par l'app elle-même, puis déclinée dans toutes les tailles.
TMP="$(mktemp -d)"
ICONSET="$TMP/AppIcon.iconset"
mkdir -p "$ICONSET"
"$BIN" --icon "$TMP/icon.png"
for s in 16 32 128 256 512; do
    sips -z $s $s "$TMP/icon.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    sips -z $((s * 2)) $((s * 2)) "$TMP/icon.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>RAM Cleaner</string>
    <key>CFBundleDisplayName</key><string>RAM Cleaner</string>
    <key>CFBundleIdentifier</key><string>local.ramcleaner</string>
    <key>CFBundleExecutable</key><string>RAMCleaner</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.2</string>
    <key>CFBundleVersion</key><string>3</string>
    <key>LSMinimumSystemVersion</key><string>15.0</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

codesign --force --sign - "$APP"
echo "OK : $APP"

# "./build.sh install" : remplace la version du dossier Applications et la relance.
if [[ "${1:-}" == "install" ]]; then
    DEST="/Applications/$APP"
    pkill -f "$APP/Contents/MacOS/RAMCleaner$" || true
    rm -rf "$DEST"
    ditto "$APP" "$DEST"
    rm -rf "$APP"
    open "$DEST"
    echo "Installée : $DEST"
fi
