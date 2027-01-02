#!/usr/bin/env bash
# Create the D1 database, the R2 bucket and the Worker in your Cloudflare account, then connect
# QuillGate to them. Run `npx wrangler login` in cloud/worker first. Safe to run again.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
ROOT="$(cd ../.. && pwd)"
D="${QUILLGATE_DATA:-$ROOT/data/cloud}"
DB=quillgate-db BUCKET=quillgate-objects
WRANGLER="${WRANGLER:-npx wrangler}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say() { printf '\n==> %s\n' "$*"; }
fail() { printf '\n%s\n' "$*" >&2; exit 1; }
# Print the id of our database from the JSON list on stdin, or nothing
db_id() {
  node -e 'const all = JSON.parse(require("fs").readFileSync(0, "utf8"));
    console.log(all.find((d) => d.name === process.argv[1])?.uuid ?? "")' "$DB"
}

[ -x node_modules/.bin/wrangler ] || { say "Installing Cloudflare's tool"; npm install; }

say "Checking your Cloudflare sign-in"
$WRANGLER d1 list --json > "$TMP/dbs" 2> "$TMP/err" || {
  cat "$TMP/err" >&2
  fail "Cloudflare did not answer. If you are not signed in, run this first:  cd cloud/worker && npx wrangler login"
}

ID="$(db_id < "$TMP/dbs")"
if [ -z "$ID" ]; then
  say "Creating the D1 database $DB"
  $WRANGLER d1 create "$DB" < /dev/null
  $WRANGLER d1 list --json > "$TMP/dbs"
  ID="$(db_id < "$TMP/dbs")"
fi
[[ "$ID" =~ ^[0-9a-f-]{36}$ ]] || fail "The database id could not be read."

say "Preparing the R2 bucket $BUCKET"
STORAGE=r2
if ! $WRANGLER r2 bucket create "$BUCKET" < /dev/null > "$TMP/r2" 2>&1 && ! grep -qi "already" "$TMP/r2"; then
  cat "$TMP/r2"
  # Packages may already be in R2, so a failure here must not hide them
  ! grep -qs '^STORAGE_BACKEND=r2' "$D/cloud.env" || fail "R2 did not answer. Nothing was changed; try again later."
  STORAGE=local
  echo "R2 is not available on this account, so encrypted packages will stay on this computer."
  echo "To use R2 later, open R2 once at dash.cloudflare.com and run this script again."
fi

sed "s/^database_id = .*/database_id = \"$ID\"/" wrangler.toml > "$TMP/config"
[ "$STORAGE" = r2 ] || sed -i '/^\[\[r2_buckets\]\]/,$d' "$TMP/config"
cp "$TMP/config" wrangler.deploy.toml

mkdir -p "$D"
TOKEN="$(sed -n 's/^CLOUD_WORKER_TOKEN=//p' "$D/cloud.env" 2> /dev/null || true)"
[ -n "$TOKEN" ] || TOKEN="$(node -p 'crypto.randomBytes(32).toString("hex")')"
echo "WORKER_TOKEN=$TOKEN" > "$TMP/secrets"

say "Publishing the Worker"
WRANGLER_OUTPUT_FILE_PATH="$TMP/deploy" $WRANGLER deploy -c wrangler.deploy.toml --secrets-file "$TMP/secrets"
URL="$(grep -oE 'https://[a-zA-Z0-9.-]+\.workers\.dev' "$TMP/deploy" | head -n 1 || true)"
[ -n "$URL" ] || fail "The Worker was published, but its workers.dev address was not reported."

say "Waiting for $URL"
# A new address can take a minute to start answering
for _ in $(seq "${SETUP_TRIES:-45}"); do
  CODE="$(curl -s -m 10 -o /dev/null -w '%{http_code}' -H @<(echo "Authorization: Bearer $TOKEN") \
    -H 'Content-Type: application/json' -d '{"sql":"SELECT 1","mode":"first"}' "${SETUP_URL:-$URL}/d1/query" || true)"
  [ "$CODE" = 200 ] && break
  sleep 2
done
[ "$CODE" = 200 ] || fail "The Worker is not answering yet (code $CODE). Wait a few minutes and run this again."

cat > "$D/cloud.env" <<ENV
DB_BACKEND=d1
STORAGE_BACKEND=$STORAGE
CLOUD_WORKER_URL=$URL
CLOUD_WORKER_TOKEN=$TOKEN
ENV
chmod 600 "$D/cloud.env"

say "Done. Database: Cloudflare D1. Encrypted packages: $([ "$STORAGE" = r2 ] && echo 'Cloudflare R2' || echo 'this computer')."
echo "Start QuillGate on the cloud database with:  make cloud"
echo "Keep the folder $D: it holds your private keys and the only copy of their passphrase."
