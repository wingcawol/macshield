#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_SRC="${ROOT_DIR}/build/MacShield.app"
DEST_DIR="/Applications"

if [[ ! -d "${APP_SRC}" ]]; then
  echo "MacShield.app not found; building first..."
  "${ROOT_DIR}/scripts/build_app.sh"
fi

if [[ ! -w "${DEST_DIR}" ]]; then
  DEST_DIR="${HOME}/Applications"
  mkdir -p "${DEST_DIR}"
fi

# Stop any running instance cleanly before replacing
pkill -x MacShield 2>/dev/null || true
sleep 0.5

rm -rf "${DEST_DIR}/MacShield.app"
cp -R "${APP_SRC}" "${DEST_DIR}/MacShield.app"
xattr -dr com.apple.quarantine "${DEST_DIR}/MacShield.app" 2>/dev/null || true

echo "Installed MacShield to ${DEST_DIR}/MacShield.app"
echo "You can now launch it from Applications, Spotlight, or double-click in Finder."
