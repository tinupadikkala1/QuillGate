#!/usr/bin/env bash
# Print the path of Cloudflare's tunnel program, downloading a fixed, checked version the first time.
set -euo pipefail
VERSION=2026.12.2
SHA256=758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2
DIR="${XDG_DATA_HOME:-$HOME/.local/share}/quillgate"
BIN="$DIR/cloudflared-$VERSION"
check() { echo "$SHA256  $1" | sha256sum --check --status; }

if [ ! -x "$BIN" ] || ! check "$BIN"; then
  [ "$(uname -sm)" = "Linux x86_64" ] || { echo "'make share' needs 64-bit Linux on an Intel or AMD processor." >&2; exit 1; }
  echo "Downloading Cloudflare's tunnel program (only the first time)..." >&2
  mkdir -p "$DIR"
  curl -fsSL -o "$BIN.part" "https://github.com/cloudflare/cloudflared/releases/download/$VERSION/cloudflared-linux-amd64" ||
    { echo "The download failed. Check your internet connection." >&2; exit 1; }
  check "$BIN.part" || { rm -f "$BIN.part"; echo "The download was damaged or changed, so it was deleted." >&2; exit 1; }
  chmod 700 "$BIN.part"
  mv "$BIN.part" "$BIN"
fi
echo "$BIN"
