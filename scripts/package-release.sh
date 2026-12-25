#!/usr/bin/env bash
# Build and package a WolfGate release archive with a matching SHA-256 checksum.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 <tag> <target-triple> [output-dir]" >&2
  exit 2
fi

TAG="$1"
TARGET="$2"
OUT_DIR="${3:-dist}"

if [[ ! "$TAG" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "Invalid release tag: $TAG" >&2
  exit 2
fi

if [[ ! "$TARGET" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "Invalid target triple: $TARGET" >&2
  exit 2
fi

cargo build --release --locked --target "$TARGET"

BIN_PATH="target/${TARGET}/release/wolfgate"
if [[ ! -f "$BIN_PATH" ]]; then
  echo "Expected release binary not found: $BIN_PATH" >&2
  exit 1
fi

ARCHIVE_BASE="wolfgate-${TAG}-${TARGET}"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$OUT_DIR" "${STAGE_DIR}/${ARCHIVE_BASE}"
cp "$BIN_PATH" LICENSE README.md "${STAGE_DIR}/${ARCHIVE_BASE}/"

ARCHIVE_PATH="${OUT_DIR}/${ARCHIVE_BASE}.tar.gz"
tar -C "$STAGE_DIR" -czf "$ARCHIVE_PATH" "$ARCHIVE_BASE"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && sha256sum "${ARCHIVE_BASE}.tar.gz" > "${ARCHIVE_BASE}.tar.gz.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && shasum -a 256 "${ARCHIVE_BASE}.tar.gz" > "${ARCHIVE_BASE}.tar.gz.sha256")
else
  echo "Neither sha256sum nor shasum found on PATH" >&2
  exit 1
fi

echo "Packaged ${ARCHIVE_PATH}"
