#!/usr/bin/env bash
# Open QuillGate in its own window. Starts the app if needed, and stops it when the last window closes.
# Usage: quillgate.sh [main|second]   "second" has its own sign-in, to act as another institution.
set -uo pipefail
REPO="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
URL="http://localhost:5173"
STATE="${XDG_DATA_HOME:-$HOME/.local/share}/quillgate"
LOG="$STATE/app.log"
PROFILE="$STATE/window-${1:-main}"
BROWSER_CMD="${QUILLGATE_BROWSER:-$(command -v google-chrome || command -v chromium || command -v chromium-browser || true)}"
mkdir -p "$STATE"

fail() {
  echo "$1" >&2
  command -v zenity >/dev/null && zenity --error --title=QuillGate --no-markup --width=420 --text="$1" 2>/dev/null
  exit 1
}
is_up() { curl -sf -m 2 "$URL/api/v1/public/health" >/dev/null 2>&1; }

[ -n "$BROWSER_CMD" ] || fail "QuillGate needs Google Chrome or Chromium to open its window."

# Only one launcher at a time may start the server
exec 9>"$STATE/lock"
flock 9
SERVER=""
if ! is_up; then
  command -v notify-send >/dev/null && notify-send -i quillgate "QuillGate" "Starting, please wait a moment..." 2>/dev/null
  bash "$REPO/backend/scripts/run_dev.sh" >"$LOG" 2>&1 9>&- &
  SERVER=$!
  trap 'kill "$SERVER" 2>/dev/null; wait "$SERVER" 2>/dev/null' EXIT
  trap 'exit 0' INT TERM HUP
  for _ in $(seq 120); do
    is_up && break
    kill -0 "$SERVER" 2>/dev/null || break
    sleep 0.5
  done
  is_up || fail "QuillGate could not start. Details are in $LOG:

$(tail -n 5 "$LOG")"
fi
flock -u 9

"$BROWSER_CMD" --app="$URL" --user-data-dir="$PROFILE" --class=QuillGate --no-first-run \
  --no-default-browser-check --window-size=1300,900 >/dev/null 2>&1 9>&-

# The launcher that started the server keeps it running while any QuillGate window is open
if [ -n "$SERVER" ]; then
  while pgrep -f -- "--user-data-dir=$STATE/window-" >/dev/null; do sleep 1; done
fi
