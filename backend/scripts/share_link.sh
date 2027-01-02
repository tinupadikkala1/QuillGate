# Sourced by run_dev.sh: wait for the app, open the tunnel and print its address.
for _ in $(seq 120); do
  curl -sf -m 5 "http://127.0.0.1:$PORT/api/v1/public/health" > /dev/null && break
  kill -0 $! 2> /dev/null || { echo "QuillGate could not start."; exit 1; }
  sleep 0.5
done
LOG="$D/tunnel.log"
# An empty config keeps any other tunnel settings on this computer out of it
"$TUNNEL" tunnel --config /dev/null --no-autoupdate --url "http://127.0.0.1:$PORT" > "$LOG" 2>&1 &
LINK=""
for _ in $(seq 60); do
  LINK="$(grep -oE 'https://[a-z0-9]+(-[a-z0-9]+)+\.trycloudflare\.com' "$LOG" | head -n 1 || true)"
  [ -n "$LINK" ] && grep -q "Registered tunnel connection" "$LOG" && break
  kill -0 $! 2> /dev/null || break
  sleep 0.5
done
[ -n "$LINK" ] || { echo "Cloudflare did not give a link. Details are in $LOG"; exit 1; }
cat << MSG

Share this link:   $LINK

It can take a minute to start working, and it works only while this window stays open.
Passwords: $D/passwords.txt (give each person only the one account they need)
On this computer you can also use http://localhost:$PORT
Press Ctrl+C here to stop sharing.
MSG
