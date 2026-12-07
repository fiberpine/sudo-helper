#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/3] Running Go unit & protocol tests..."
go test -v ./...

echo "[2/3] Cross-compiling server & client binaries..."
make build-server build-client

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "[3/3] Checking macOS Touch ID helper build & LAContext..."
  make build-darwin-touchid
  ./dist/sudo-helper-touchid --check || true
else
  echo "[3/3] Non-macOS host; skipping darwin-touchid build."
fi

echo "Smoke test finished successfully."
