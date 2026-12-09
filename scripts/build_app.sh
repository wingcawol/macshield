#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="MacShield"
APP_VERSION="1.3.3"
APP_BUILD="10"
VOLUME_NAME="${APP_NAME} Installer"
BUILD_DIR="${ROOT_DIR}/build"
APP_BUNDLE="${BUILD_DIR}/${APP_NAME}.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
ICONSET_DIR="${BUILD_DIR}/AppIcon.iconset"
DMG_STAGING="${BUILD_DIR}/dmg_staging"
DMG_RW="${BUILD_DIR}/${APP_NAME}-Installer-rw.dmg"
DMG_PATH="${BUILD_DIR}/${APP_NAME}-Installer.dmg"

echo "==> 1/5 Building ${APP_NAME} v${APP_VERSION} (release)..."
cd "${ROOT_DIR}"
swift build -c release

BIN_PATH="$(swift build -c release --show-bin-path)/${APP_NAME}"
if [[ ! -f "${BIN_PATH}" ]]; then
  echo "Error: compiled binary not found at ${BIN_PATH}" >&2
  exit 1
fi

echo "==> 2/5 Generating native macOS AppIcon.icns & DMG background..."
mkdir -p "${BUILD_DIR}"
rm -rf "${ICONSET_DIR}"
swift "${ROOT_DIR}/scripts/generate_icon.swift" "${ICONSET_DIR}"
iconutil -c icns "${ICONSET_DIR}" -o "${BUILD_DIR}/AppIcon.icns"
rm -rf "${ICONSET_DIR}"

echo "==> 3/5 Packaging ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${BIN_PATH}" "${MACOS_DIR}/${APP_NAME}"
chmod +x "${MACOS_DIR}/${APP_NAME}"
cp "${BUILD_DIR}/AppIcon.icns" "${RESOURCES_DIR}/AppIcon.icns"

cat > "${CONTENTS_DIR}/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>ko</string>
    <key>CFBundleExecutable</key>
    <string>MacShield</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.macshield.security</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>MacShield</string>
    <key>CFBundleDisplayName</key>
    <string>MacShield</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${APP_BUILD}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
EOF

echo "==> 4/5 Applying ad-hoc code signature..."
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "==> 5/5 Creating styled drag-and-drop installer DMG (${DMG_PATH})..."
rm -rf "${DMG_STAGING}" "${DMG_RW}" "${DMG_PATH}"
mkdir -p "${DMG_STAGING}/.background"

cp -R "${APP_BUNDLE}" "${DMG_STAGING}/${APP_NAME}.app"
ln -s /Applications "${DMG_STAGING}/Applications"
swift "${ROOT_DIR}/scripts/generate_dmg_bg.swift" "${DMG_STAGING}/.background/background.png" "${APP_VERSION}"
cp "${BUILD_DIR}/AppIcon.icns" "${DMG_STAGING}/.VolumeIcon.icns"

# Create temporary Read-Write DMG so Finder can bake custom layout, icon positions, and background into .DS_Store
hdiutil create \
  -volname "${VOLUME_NAME}" \
  -srcfolder "${DMG_STAGING}" \
  -ov \
  -format UDRW \
  -size 40m \
  "${DMG_RW}"

MOUNT_POINT="/Volumes/${VOLUME_NAME}"
# Detach any leftover volume with the same name first
if [[ -d "${MOUNT_POINT}" ]]; then
  hdiutil detach "${MOUNT_POINT}" -force 2>/dev/null || true
fi

DEVICE=$(hdiutil attach -readwrite -noverify -noautoopen "${DMG_RW}" | awk '/Apple_HFS|Apple_APFS/ {print $1; exit}')
sleep 1

# Enable custom volume icon attribute if SetFile is available
if command -v SetFile >/dev/null 2>&1; then
  SetFile -a C "${MOUNT_POINT}" 2>/dev/null || true
  SetFile -a V "${MOUNT_POINT}/.background" 2>/dev/null || true
  SetFile -a V "${MOUNT_POINT}/.VolumeIcon.icns" 2>/dev/null || true
fi

# Style the Finder window (skipped gracefully on headless CI environments)
if [[ -z "${CI:-}" ]]; then
  osascript << EOF || true
tell application "Finder"
    tell disk "${VOLUME_NAME}"
        open
        set current view of container window to icon view
        set toolbar visible of container window to false
        set statusbar visible of container window to false
        set the bounds of container window to {200, 140, 860, 588}
        set viewOptions to the icon view options of container window
        set arrangement of viewOptions to not arranged
        set icon size of viewOptions to 104
        set text size of viewOptions to 13
        set background picture of viewOptions to file ".background:background.png"
        set position of item "${APP_NAME}.app" of container window to {180, 224}
        set position of item "Applications" of container window to {480, 224}
        close
        open
        update without registering applications
        delay 2
        close
    end tell
end tell
EOF
fi

sync
hdiutil detach "${DEVICE}" -force 2>/dev/null || hdiutil detach "${MOUNT_POINT}" -force 2>/dev/null || true
sleep 1

# Convert styled RW DMG into compact read-only UDZO DMG
hdiutil convert "${DMG_RW}" -format UDZO -imagekey zlib-level=9 -o "${DMG_PATH}"
rm -rf "${DMG_STAGING}" "${DMG_RW}" "${BUILD_DIR}/AppIcon.icns" "${BUILD_DIR}/dmg_bg_preview.png"

echo ""
echo "Build succeeded!"
echo "Double-clickable App: ${APP_BUNDLE}"
echo "Styled Installer DMG: ${DMG_PATH}"
echo "Install directly:     ./scripts/install_app.sh"
