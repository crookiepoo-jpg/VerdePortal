#!/data/data/com.termux/files/usr/bin/bash
# Start/watchdog old-phone node. Server+camera get priority.
set -u
cd "$HOME/oldphone-node" || exit 1
set -a; [ -f "$HOME/.node.env" ] && . "$HOME/.node.env"; set +a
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
