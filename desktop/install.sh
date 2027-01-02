#!/usr/bin/env bash
# Add QuillGate to the applications menu of the current user: `make desktop`. `--remove` takes it away.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
ENTRY="$DATA/applications/quillgate.desktop"
ICON="$DATA/icons/hicolor/scalable/apps/quillgate.svg"

if [ "${1:-}" = "--remove" ]; then
  rm -f "$ENTRY" "$ICON"
  echo "QuillGate was removed from the applications menu. Its data was kept."
  exit 0
fi

mkdir -p "$(dirname "$ENTRY")" "$(dirname "$ICON")"
cp "$HERE/quillgate.svg" "$ICON"
cat > "$ENTRY" <<DESKTOP
[Desktop Entry]
Type=Application
Name=QuillGate
Comment=Post-quantum secure document exchange
Exec=bash "$HERE/quillgate.sh" main
Icon=quillgate
Terminal=false
Categories=Office;Security;
StartupWMClass=QuillGate
Actions=second;

[Desktop Action second]
Name=Open a second window (another user)
Exec=bash "$HERE/quillgate.sh" second
DESKTOP
update-desktop-database "$(dirname "$ENTRY")" 2>/dev/null || true
gtk-update-icon-cache -q -t "$DATA/icons/hicolor" 2>/dev/null || true
echo "QuillGate is in your applications menu. Press the Super (Windows) key and type: QuillGate"
