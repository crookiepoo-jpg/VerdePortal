#!/data/data/com.termux/files/usr/bin/bash
# v1.3.2 Tailscale auto-fix (union allowlist, tailnet status 200) + restart-actually-restarts + version/token verify (v1.3 approval overhaul): push server, kill old node reliably, restart, verify approve+pending.
# Pairing: Samsung PAIR tap -> verde APPROVE tap OR verde-complete.sh ADB auto-approve OR approve-now.sh on verde.
set -u
LAN=192.168.4.26; TAIL=100.86.112.88; PORT=8788
SRC="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$HOME/.oldphone-node.env" ] || { echo "Missing ~/.oldphone-node.env"; exit 1; }
set -a; . "$HOME/.oldphone-node.env"; set +a
[ -n "${NODE_TOKEN:-}" ] || { echo "NODE_TOKEN empty in env file"; exit 1; }
adb connect $LAN:5555 || { echo "ADB to verde failed - wireless debugging on?"; exit 1; }
adb -s $LAN:5555 push "$SRC/node/node_server.py" /sdcard/Download/node_server.py
adb -s $LAN:5555 push "$SRC/scripts/start-node.sh" /sdcard/Download/start-node.sh
adb -s $LAN:5555 push "$SRC/scripts/approve-now.sh" /sdcard/Download/approve-now.sh
# focus verified, ONE command per ADB typing, NO semicolons
# (semicolons were split by verde /system/bin/sh - kills never reached Termux, old server survived).
vtype() { case "$1" in *';'*|*'&'*|*'|'*) echo "refusing ADB-type metachars: $1"; exit 1;; esac
  adb -s $LAN:5555 shell input text "$1"; adb -s $LAN:5555 shell input keyevent 66; sleep "${2:-1}"; }
FOC=""
for i in 1 2 3; do
  adb -s $LAN:5555 shell input keyevent 224 >/dev/null 2>&1
  adb -s $LAN:5555 shell monkey -p com.termux -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep 2
  FOC=$(adb -s $LAN:5555 shell dumpsys window windows 2>/dev/null | grep -iE 'mCurrentFocus|mFocusedApp' | head -2)
  case "$FOC" in *com.termux*) break;; esac
  FOC=$(adb -s $LAN:5555 shell dumpsys activity activities 2>/dev/null | grep -iE 'topResumedActivity|mResumedActivity' | head -2)
  case "$FOC" in *com.termux*) break;; esac
done
case "$FOC" in *com.termux*) echo "verde Termux foreground verified";; *)
  echo "FAILED: verde Termux not foreground - unlock verde, open Termux, rerun. Refusing to type into wrong shell."; exit 1;; esac
adb -s $LAN:5555 shell input keycombination 113 31; sleep 1
vtype 'cp%s~/storage/downloads/node_server.py%s~/storage/downloads/start-node.sh%s~/storage/downloads/approve-now.sh%s~/oldphone-node/' 1
vtype 'tmux%skill-session%s-t%soldnode' 1
vtype 'pkill%s-f%s[s]tart-node.sh' 1
vtype 'pkill%s-f%s[n]ode_server.py' 2
vtype 'tmux%snew%s-d%s-s%soldnode%sbash%s~/oldphone-node/start-node.sh' 3
WANT=$(tr -d ' \r\n' < "$SRC/version.txt" 2>/dev/null)
VER=""
for i in $(seq 1 15); do
  VER=$(curl -s -m 4 http://$LAN:$PORT/version 2>/dev/null)
  case "$VER" in *"\"version\": \"$WANT\""*|*"\"version\":\"$WANT\""*) break;; esac
  sleep 2
done
case "$VER" in *"\"version\": \"$WANT\""*|*"\"version\":\"$WANT\""*) echo "NEW server v$WANT verified live: $VER";;
  *) echo "FAILED: OLD SERVER STILL RUNNING - /version='${VER:-empty}' expected v$WANT. On verde Termux run each line separately: pkill -f node_server.py THEN tmux new -d -s oldnode bash ~/oldphone-node/start-node.sh THEN rerun."; exit 1;; esac
ST=$(curl -s -m 15 -w '\n%{http_code}' -H "X-Node-Token: $NODE_TOKEN" http://$LAN:$PORT/status 2>/dev/null)
case "$ST" in *'"security"'*200) echo "token in sync: authenticated /status 200";;
  *) echo "FAILED: authenticated /status not 200: $ST - token mismatch, run verde-complete.sh (re-syncs token)."; exit 1;; esac
echo "LAN:     $(curl -s -m 4 http://$LAN:$PORT/health)"
echo "Tailnet: $(curl -s -m 15 http://$TAIL:$PORT/health)"
TST=$(curl -s -m 15 -w '\n%{http_code}' -H "X-Node-Token: $NODE_TOKEN" http://$TAIL:$PORT/status)
case "$TST" in *'"security"'*200) echo "tailnet /status 200 OK";; *) echo "FAILED: TAILSCALE STATUS FAILED: tailnet /status not 200: $TST - run verde-complete.sh (auto re-seeds allowlist + restart + opens Tailscale)"; exit 1;; esac
echo "Handshake: $(curl -s -m 4 http://$TAIL:$PORT/handshake/challenge | head -c 120)"
# v1.2 single APPROVE button: open approve screen on verde, app auto-requests on launch
adb -s $LAN:5555 shell am start -a android.intent.action.VIEW -d "http://127.0.0.1:$PORT/approve" >/dev/null 2>&1 || true
echo "Approve screen opened on verde: http://127.0.0.1:$PORT/approve (also http://$TAIL:$PORT/approve from Samsung)"
echo "Open Verde Portal on Samsung -> it auto-requests pairing -> tap the one huge APPROVE button on verde -> auto-login. No token/QR/clipboard."
echo "Approve page from Samsung LAN (expect 200): $(curl -s -m 4 -o /dev/null -w '%{http_code}' http://$LAN:$PORT/approve)"
echo "Unauth security check (expect 401): $(curl -s -m 4 -o /dev/null -w '%{http_code}' http://$TAIL:$PORT/security/events)"
echo "Pending-pair endpoint from Samsung (token auth): $(curl -s -m 4 -H "X-Node-Token: $NODE_TOKEN" http://$LAN:$PORT/pair/pending)"
echo "Fallbacks if web APPROVE misbehaves: verde-complete.sh auto-approves via ADB; or on verde: bash ~/oldphone-node/approve-now.sh"

# --- v1.4 camera integrated: same Verde Portal APK on verde = camera mode ---
echo "== Camera mode on verde (same app, auto-detected) =="
APK=$(find ~/downloads/verde-apk -name '*.apk' 2>/dev/null | head -1)
if [ -n "$APK" ]; then
  adb -s $LAN:5555 install -r "$APK" && echo "Verde Portal v1.4 installed on verde (updates in place)"
else
  echo "WARN no APK in ~/downloads/verde-apk - ship first (bash ~/ship.sh), camera install skipped"
fi
adb -s $LAN:5555 shell pm grant com.crookiepoo.verdeportal android.permission.CAMERA || true
adb -s $LAN:5555 shell pm grant com.crookiepoo.verdeportal android.permission.POST_NOTIFICATIONS || true
adb -s $LAN:5555 shell appops set com.crookiepoo.verdeportal CAMERA allow || true
adb -s $LAN:5555 shell cmd deviceidle whitelist +com.crookiepoo.verdeportal >/dev/null 2>&1 || true
adb -s $LAN:5555 shell am force-stop com.crookiepoo.verdeportal || true
adb -s $LAN:5555 shell am start -n com.crookiepoo.verdeportal/.MainActivity --ez cam_mode true --es cam_token "$NODE_TOKEN" >/dev/null
echo "Camera mode launched on verde (token set, never printed). Tap START CAMERA if not auto-live."
for i in 1 2 3 4 5 6; do
  CH=$(curl -s -m 4 http://$LAN:8789/health)
  case "$CH" in *'"ok":true'*) echo "CAMERA health LAN: $CH"; break;; esac
  sleep 3
done
echo "CAMERA snapshot LAN (expect 200): $(curl -s -m 8 -o /dev/null -w '%{http_code} %{size_download}B' -H "X-Cam-Token: $NODE_TOKEN" http://$LAN:8789/snapshot.jpg)"
echo "CAMERA health tailnet: $(curl -s -m 10 http://$TAIL:8789/health)"
echo "Stream: http://$TAIL:8789/stream.mjpg (Samsung only, token header via app)"
