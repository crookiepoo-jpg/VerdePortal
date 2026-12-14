#!/data/data/com.termux/files/usr/bin/bash
# Push approve-pairing server to verde, restart node, open single APPROVE screen.
# No token/QR/clipboard pairing in v1.2: Samsung requests, verde APPROVE tap, auto handshake.
set -u
LAN=192.168.4.26; TAIL=100.86.112.88; PORT=8788
SRC="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$HOME/.oldphone-node.env" ] || { echo "Missing ~/.oldphone-node.env"; exit 1; }
set -a; . "$HOME/.oldphone-node.env"; set +a
[ -n "${NODE_TOKEN:-}" ] || { echo "NODE_TOKEN empty in env file"; exit 1; }
adb connect $LAN:5555 || { echo "ADB to verde failed - wireless debugging on?"; exit 1; }
adb -s $LAN:5555 push "$SRC/node/node_server.py" /sdcard/Download/node_server.py
adb -s $LAN:5555 push "$SRC/scripts/start-node.sh" /sdcard/Download/start-node.sh
adb -s $LAN:5555 shell monkey -p com.termux -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep 2
adb -s $LAN:5555 shell input keycombination 113 31; sleep 1
adb -s $LAN:5555 shell input text 'cp%s~/storage/downloads/node_server.py%s~/storage/downloads/start-node.sh%s~/oldphone-node/'
adb -s $LAN:5555 shell input keyevent 66; sleep 1
adb -s $LAN:5555 shell input text 'tmux%skill-session%s-t%soldnode;%spkill%s-f%snode_server.py'
adb -s $LAN:5555 shell input keyevent 66; sleep 2
adb -s $LAN:5555 shell input text 'tmux%snew%s-d%s-s%soldnode%sbash%s~/oldphone-node/start-node.sh'
adb -s $LAN:5555 shell input keyevent 66; sleep 4
echo "LAN:     $(curl -s -m 4 http://$LAN:$PORT/health)"
echo "Tailnet: $(curl -s -m 4 http://$TAIL:$PORT/health)"
echo "Handshake: $(curl -s -m 4 http://$TAIL:$PORT/handshake/challenge | head -c 120)"
# v1.2 single APPROVE button: open approve screen on verde, app auto-requests on launch
adb -s $LAN:5555 shell am start -a android.intent.action.VIEW -d "http://127.0.0.1:$PORT/approve" >/dev/null 2>&1 || true
echo "Approve screen opened on verde: http://127.0.0.1:$PORT/approve (also http://$TAIL:$PORT/approve from Samsung)"
echo "Open Verde Portal on Samsung -> it auto-requests pairing -> tap the one huge APPROVE button on verde -> auto-login. No token/QR/clipboard."
echo "Approve page from Samsung LAN (expect 200): $(curl -s -m 4 -o /dev/null -w '%{http_code}' http://$LAN:$PORT/approve)"
echo "Unauth security check (expect 401): $(curl -s -m 4 -o /dev/null -w '%{http_code}' http://$TAIL:$PORT/security/events)"
