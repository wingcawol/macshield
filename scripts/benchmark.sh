#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_JSON="${ROOT_DIR}/build/benchmark_latest.json"

cd "${ROOT_DIR}"
mkdir -p "${ROOT_DIR}/build"

echo "==> Building MacShieldBench (release)..."
swift build -c release --product MacShieldBench

BIN_PATH="$(swift build -c release --product MacShieldBench --show-bin-path)/MacShieldBench"
echo "==> Running MacShield performance benchmarks..."
"${BIN_PATH}" --json "${OUT_JSON}"
