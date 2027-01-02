#!/usr/bin/env bash
# Start QuillGate for a demo: `make dev`, then open http://localhost:5173. Ctrl+C stops it.
# Everything it stores lives in data/demo; delete that folder to start fresh.
# `make cloud` runs the same app on Cloudflare D1 and R2; its private keys stay in data/cloud.
# `make share` runs the cloud version behind a temporary public web address.
set -euo pipefail
cd "$(dirname "$0")/../.."
MODE="${1:-demo}"
SHARE=""
[ "$MODE" != share ] || { MODE=cloud; SHARE=1; }
PORT="${QUILLGATE_PORT:-8000}"
D="${QUILLGATE_DATA:-$PWD/data/$MODE}"
PY="$PWD/.venv/bin/python"

[ -x "$PY" ] && [ -d frontend/node_modules ] || { echo "Run 'make setup' first."; exit 1; }
for port in $PORT $([ -n "$SHARE" ] || echo 5173); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "Port $port is already in use. Is QuillGate already running?"; exit 1
  fi
done

if [ "$MODE" = cloud ]; then
  [ -s "$D/cloud.env" ] || { echo "The cloud database is not set up yet. Run 'make cloud-setup' first."; exit 1; }
  set -a; . "$D/cloud.env"; set +a
else
  export DB_BACKEND=sqlite STORAGE_BACKEND=local
fi

[ -z "$SHARE" ] || TUNNEL="$(bash backend/scripts/get_cloudflared.sh)"

umask 077
mkdir -p "$D"
[ -s "$D/secret_key" ] || "$PY" -c 'import secrets; print(secrets.token_hex(32))' > "$D/secret_key"
[ -s "$D/platform_passphrase" ] || "$PY" -c 'import secrets; print(secrets.token_hex(16))' > "$D/platform_passphrase"
export SECRET_KEY PLATFORM_KEY_PASSPHRASE
SECRET_KEY="$(cat "$D/secret_key")"
PLATFORM_KEY_PASSPHRASE="$(cat "$D/platform_passphrase")"
export DEMO_MODE=true SQLITE_PATH="$D/pqdx.sqlite3" KEYSTORE_DIR="$D/keystore" \
  LOCAL_STORAGE_DIR="$D/packages" DRAFT_STORAGE_DIR="$D/drafts" BUNDLE_STORAGE_DIR="$D/bundles" \
  PLATFORM_ADMIN_EMAIL="admin@pqdx.local" PLATFORM_ADMIN_PASSWORD="ChangeMe-Admin-2026!"

if [ ! -f "$D/ready" ]; then
  echo "First start: creating the demo institutions, accounts and keys..."
  [ "$MODE" != cloud ] || echo "This can take a few minutes, because every step is saved in the cloud."
  "$PY" backend/scripts/bootstrap_platform.py
  "$PY" backend/scripts/seed_demo.py
  touch "$D/ready"
fi
if [ "$MODE" = cloud ] && [ ! -f "$D/secured" ]; then
  echo "Replacing the public demo passwords with private ones..."
  PYTHONPATH=backend "$PY" backend/scripts/secure_demo.py "$D/passwords.txt"
  touch "$D/secured"
fi

if [ -n "$SHARE" ]; then
  echo "Building the website..."
  (cd frontend && node_modules/.bin/vite build --logLevel error)
  # cloudflared is the only way in, so the visitor address it reports can be trusted
  export FRONTEND_DIST_DIR="$PWD/frontend/dist" CLIENT_IP_HEADER=CF-Connecting-IP
fi

trap 'kill $(jobs -p) 2>/dev/null || true; wait || true' EXIT
trap 'exit 0' INT TERM
.venv/bin/uvicorn app.main:create_app --app-dir backend --factory --host 127.0.0.1 --port "$PORT" --log-level warning &
if [ -n "$SHARE" ]; then
  . backend/scripts/share_link.sh
  wait -n
  echo "QuillGate or its link stopped, so the rest is being stopped too."
  exit 1
fi
(cd frontend && exec node_modules/.bin/vite --port 5173 --strictPort --logLevel warn) &
echo
echo "QuillGate is starting. Open http://localhost:5173 in your browser."
[ "$MODE" != cloud ] || echo "Your passwords are in $D/passwords.txt"
echo "Press Ctrl+C here to stop it."
wait -n
echo "One part of QuillGate stopped, so the rest is being stopped too."
exit 1
