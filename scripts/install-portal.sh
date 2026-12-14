#!/data/data/com.termux/files/usr/bin/bash
# Push handshake server to verde, restart node, pair Verde Portal app automatically.
# Token is read locally from ~/.oldphone-node.env, never printed, never in the zip.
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
adb -s $LAN:5555 shell input text 'tmux%skill-session%s-t%soldnode'
adb -s $LAN:5555 shell input keyevent 66; sleep 1
adb -s $LAN:5555 shell input text 'tmux%snew%s-d%s-s%soldnode%sbash%s~/oldphone-node/start-node.sh'
adb -s $LAN:5555 shell input keyevent 66; sleep 4
echo "LAN:     $(curl -s -m 4 http://$LAN:$PORT/health)"
echo "Tailnet: $(curl -s -m 4 http://$TAIL:$PORT/health)"
echo "Handshake: $(curl -s -m 4 http://$TAIL:$PORT/handshake/challenge | head -c 120)"
# Pairing QR + deep link generated locally from env (contains token: keep private, delete after pairing)
LINK="verdeportal://pair?token=$NODE_TOKEN"
if command -v qrencode >/dev/null; then
  qrencode -o "$HOME/downloads/verde-pairing-qr.png" "$LINK"; chmod 600 "$HOME/downloads/verde-pairing-qr.png"
  echo "Pairing QR: ~/downloads/verde-pairing-qr.png (scan with camera, then delete it)"
elif python3 -c 'import segno' 2>/dev/null; then
  LINK="$LINK" python3 -c 'import os,segno; segno.make(os.environ["LINK"]).save(os.path.expanduser("~/downloads/verde-pairing-qr.png"),scale=8)'
  chmod 600 "$HOME/downloads/verde-pairing-qr.png"; echo "Pairing QR: ~/downloads/verde-pairing-qr.png (scan, then delete)"
else
  echo "No QR tool (pkg install qrencode). Opening app pairing link directly instead."
fi
# Auto-open app with pairing link on this phone (token stays on-device)
command -v termux-open-url >/dev/null && termux-open-url "$LINK" || am start -a android.intent.action.VIEW -d "$LINK" >/dev/null 2>&1 || true
echo "Verde Portal should open and auto-pair + auto-login. After that: RSA handshake, no token sent."
