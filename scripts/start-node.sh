#!/data/data/com.termux/files/usr/bin/bash
# Start/watchdog old-phone node. Server+camera get priority.
set -u
cd "$HOME/oldphone-node" || exit 1
set -a; [ -f "$HOME/.node.env" ] && . "$HOME/.node.env"; [ -f "$HOME/oldphone-node/partition.env" ] && . "$HOME/oldphone-node/partition.env"; set +a
# Logical partition resource limits: file-size cap + process cap, server priority.
ulimit -f 262144 2>/dev/null || true
ulimit -u 512 2>/dev/null || true
mkdir -p "$HOME/oldphone-node/server/state" "$HOME/oldphone-node/server/logs" "$HOME/oldphone-node/server/snapshots" "$HOME/oldphone-node/server/events" "$HOME/oldphone-node/server/backups" "$HOME/oldphone-node/server/tmp" 2>/dev/null || true
for f in node.log events.log security_events.jsonl; do [ -f "$f" ] && [ "$(wc -c < "$f" 2>/dev/null || echo 0)" -gt 5242880 ] && mv -f "$f" "$f.1"; done
export NODE_PORT="${NODE_PORT:-8788}" NODE_MOTION="${NODE_MOTION:-1}" NODE_SCAN_EVERY="${NODE_SCAN_EVERY:-60}"
termux-wake-lock 2>/dev/null || true
while true; do
  python3 node_server.py >> node.log 2>&1 &
  PID=$!
  renice -n -5 -p "$PID" 2>/dev/null || renice -n -1 -p "$PID" 2>/dev/null || true
  echo "$(date '+%F %T') started pid $PID" >> node.log
  # Memory guard: restart if RSS > 300 MB; check every 60s.
  while kill -0 "$PID" 2>/dev/null; do
    sleep 60
    RSS=$(awk '/VmRSS/{print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)
    if [ "${RSS:-0}" -gt 307200 ] 2>/dev/null; then
      echo "$(date '+%F %T') memory guard restart rss=${RSS}kB" >> node.log
      kill "$PID" 2>/dev/null; break
    fi
  done
  wait "$PID" 2>/dev/null
  echo "$(date '+%F %T') exited, restart in 5s" >> node.log
  sleep 5
done
