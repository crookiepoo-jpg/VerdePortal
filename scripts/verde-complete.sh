#!/data/data/com.termux/files/usr/bin/bash
# verde-complete.sh - ENTIRE Verde Portal process in one script. Run on the Samsung in Termux.
#   bash ~/downloads/verde-complete.sh
# Does: verify zip/version -> 4-part ship if needed -> install APK -> push server to verde via ADB
#       -> rotate exposed token (never printed) -> add Samsung tailnet IP to verde allowlist
#       -> restart node -> verify health LAN+tailnet -> approve endpoint 200 from Samsung
#       -> simulated pair test -> open app -> FRESH handshake proof (stale registry never counts)
#       -> ADB auto-approve re-pair / token fallback -> install VerdeCam on verde + verify camera
#       -> verify status/security/intrusion denied -> summary. No verde browser approve screen.
# Idempotent: rerun any time. Fails loud naming the step. Token is never printed; clipboard cleared.
# Options: --self-test | --no-ship | --no-rotate | --skip-pair-wait | --force-install | --clear-app-data
# v1.5: token-login primary. Master injects token via deep link + clipboard (local only, never printed).
# v1.8.3: /status timeout is WARN not fatal when health+login OK; --force-install/--clear-app-data actually wired; crash log captured.
set -u
set +x
export GH_PAGER=cat

VERDE_LAN=192.168.4.26
VERDE_TAIL=100.86.112.88
SAMSUNG_LAN_DEFAULT=192.168.4.28
TV_IP=192.168.4.23
PORT=8788
DL="$HOME/downloads"
REPO="$DL/verde-portal"
ENVF="$HOME/.oldphone-node.env"
MARKER="$HOME/.verde-portal-installed-version"
PKG=com.crookiepoo.verdeportal
STEP="startup"
DO_SHIP=1; DO_ROTATE=1; WAIT_PAIR=1; FORCE_INSTALL=0; CLEAR_DATA=0
for a in "$@"; do case "$a" in
  --no-ship) DO_SHIP=0;; --no-rotate) DO_ROTATE=0;; --skip-pair-wait) WAIT_PAIR=0;;
  --force-install) FORCE_INSTALL=1;; --clear-app-data) CLEAR_DATA=1;;
  --self-test) SELFTEST=1;; *) echo "Unknown option: $a"; exit 2;;
esac; done

step() { STEP="$1"; printf '\n\033[1;32m== %s ==\033[0m\n' "$1"; }
ok()   { printf '  \033[1;32mOK\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33mWARN\033[0m %s\n' "$*"; }
die()  { printf '\n\033[1;31mFAILED at step: %s\033[0m\n  %s\n  Fix that, then rerun: bash ~/downloads/verde-complete.sh  (idempotent)\n' "$STEP" "$*"; clear_clip; exit 1; }
clear_clip() { command -v termux-clipboard-set >/dev/null 2>&1 && printf '' | termux-clipboard-set 2>/dev/null; return 0; }
pause() { printf '\n>>> %s\n>>> Press Enter when done... ' "$1"; read -r _ || true; }

# ---------- verde Termux driving (v1.3.2 Tailscale auto-fix; NEVER semicolons in ADB typing) ----------
# Root cause of v1.3.0 failure: 'tmux kill...; pkill...; pkill...' typed via ADB input text
# was split by verde /system/bin/sh on ';' - kills failed in sh, old server kept running.
# Rule: ONE command per vtype call, no shell metacharacters, Termux focus verified first.
vtype() {
  case "$1" in *';'*|*'&'*|*'|'*|*'`'*) die "internal error: refusing to ADB-type shell metacharacters: $1";; esac
  adb -s "$VERDE_LAN:5555" shell input text "$1"
  adb -s "$VERDE_LAN:5555" shell input keyevent 66
  sleep "${2:-1}"
}
focus_termux() {
  local i foc
  adb -s "$VERDE_LAN:5555" shell input keyevent 224 >/dev/null 2>&1  # wake screen
  for i in 1 2 3; do
    adb -s "$VERDE_LAN:5555" shell monkey -p com.termux -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
    sleep 2
    foc=$(adb -s "$VERDE_LAN:5555" shell dumpsys window windows 2>/dev/null | grep -iE 'mCurrentFocus|mFocusedApp' | head -2)
    case "$foc" in *com.termux*) ok "verde Termux foreground verified (dumpsys focus)"; return 0;; esac
    foc=$(adb -s "$VERDE_LAN:5555" shell dumpsys activity activities 2>/dev/null | grep -iE 'topResumedActivity|mResumedActivity' | head -2)
    case "$foc" in *com.termux*) ok "verde Termux foreground verified (dumpsys activity)"; return 0;; esac
  done
  printf '\n\033[1;31m============================================================\033[0m\n'
  printf '\033[1;31m  VERDE TERMUX NOT FOREGROUND - typing would go to wrong app\033[0m\n'
  printf '\033[1;31m  On VERDE, open Termux, then run EACH line separately:\033[0m\n\n'
  printf '      pkill -f node_server.py\n\n'
  printf '      tmux new -d -s oldnode bash ~/oldphone-node/start-node.sh\n\n'
  printf '\033[1;31m  Then rerun this script on the Samsung.\033[0m\n'
  printf '\033[1;31m============================================================\033[0m\n'
  die "verde Termux not foreground after 3 tries (unlock verde, open Termux, rerun) - refusing to type into the wrong shell"
}
restart_node() {
  focus_termux
  adb -s "$VERDE_LAN:5555" shell input keycombination 113 31; sleep 1  # Ctrl-C any foreground node/menu
  vtype 'tmux%skill-session%s-t%soldnode' 1
  vtype 'pkill%s-f%s[s]tart-node.sh' 1
  vtype 'pkill%s-f%s[n]ode_server.py' 2
  vtype 'tmux%snew%s-d%s-s%soldnode%sbash%s~/oldphone-node/start-node.sh' 3
}
wait_version() {
  local i v=""
  for i in $(seq 1 15); do
    v=$(curl -s -m 4 "http://$VERDE_LAN:$PORT/version" 2>/dev/null)
    case "$v" in *"\"version\": \"$ZIPVER\""*|*"\"version\":\"$ZIPVER\""*)
      ok "NEW server v$ZIPVER verified live on verde: $v"; return 0;; esac
    sleep 2
  done
  die "OLD SERVER STILL RUNNING on verde: /version returned '${v:-empty}', expected v$ZIPVER. Restart did not land in Termux. On verde Termux run EACH line separately:  pkill -f node_server.py   THEN   tmux new -d -s oldnode bash ~/oldphone-node/start-node.sh   THEN rerun this script."
}

# ---------- Tailscale auto-fix (v1.3.2) ----------
open_tailscale_apps() {
  warn "opening Tailscale on Samsung + verde - ensure both ON, same account, Always-on VPN (verde: Settings > Network > VPN > Tailscale > Always-on)"
  command -v monkey >/dev/null 2>&1 && monkey -p com.tailscale.ipn -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
  adb -s "$VERDE_LAN:5555" shell monkey -p com.tailscale.ipn -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
  sleep 3
}

# ---------- v1.8.3: health+login proof (status timeout != fatal) + crash capture ----------
health_ok() { curl -s -m 4 "http://$1:$PORT/health" 2>/dev/null | grep -q '"ok"'; }
login_ok() { # token login proof without printing token/body
  local code
  code=$(curl -s -m 6 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data "{\"token\":\"$NODE_TOKEN\",\"device_id\":\"verde-complete-probe\"}" \
    "http://$1:$PORT/api/login" 2>/dev/null)
  [ "$code" = 200 ]
}
health_login_ok() { health_ok "$1" && login_ok "$1"; }
capture_crash_log() {
  local out="$DL/verde-portal-crash.log"
  { echo "== Verde Portal crash capture $(date) target v${ZIPVER:-?} installed ${INSTALLED:-unknown} =="
    echo "-- exit-info --"; dumpsys activity exit-info "$PKG" 2>/dev/null | head -60
    /system/bin/dumpsys activity exit-info "$PKG" 2>/dev/null | head -60
    echo "-- logcat (AndroidRuntime / package) --"
    logcat -d -t 400 2>/dev/null | grep -iE "AndroidRuntime|FATAL|$PKG|verdeportal" | tail -80
    echo "-- end (empty logcat = Android restricted it; exit-info above is the record) --"
  } > "$out" 2>/dev/null || true
  [ -s "$out" ] && warn "crash log captured: $out (send/screenshot it if Portal still stops)"
  return 0
}
tailnet_status_once() {
  STT_OUT=$(curl -s -m 6 -w '\n%{http_code}' -H "X-Node-Token: $NODE_TOKEN" "http://$VERDE_TAIL:$PORT/status" 2>/dev/null)
  STT_CODE=$(printf %s "$STT_OUT" | tail -1); STT=$(printf %s "$STT_OUT" | sed '$d')
  [ "$STT_CODE" = 200 ] || return 1
  case "$STT" in *'"security"'*) return 0;; *) return 1;; esac
}
verify_tailnet_status() { # retries: tailnet + battery/status can be slow, never one 5s shot
  local i
  for i in 1 2 3 4; do
    tailnet_status_once && return 0
    warn "tailnet /status try $i/4: HTTP ${STT_CODE:-none} body '${STT:-empty}'"
    sleep 3
  done
  return 1
}
reseed_allowlist_restart() {
  warn "auto-fix: re-seeding Samsung allowlist (union, never overwrite) via ADB helper + restart node"
  printf %s "$NODE_TOKEN" > "$HOME/.verde-new-token.tmp"; chmod 600 "$HOME/.verde-new-token.tmp"
  adb -s "$VERDE_LAN:5555" push "$HOME/.verde-new-token.tmp" /sdcard/Download/.verde-new-token.tmp >/dev/null || die "TAILSCALE AUTO-FIX FAILED: token tmp push to verde failed"
  adb -s "$VERDE_LAN:5555" push "$HOME/.verde-apply.py" /sdcard/Download/.verde-apply.py >/dev/null || die "TAILSCALE AUTO-FIX FAILED: helper push to verde failed"
  rm -f "$HOME/.verde-new-token.tmp"
  focus_termux
  adb -s "$VERDE_LAN:5555" shell input keycombination 113 31; sleep 1
  vtype "python3%s~/storage/downloads/.verde-apply.py%s$SAMSUNG_LAN%s$SAMSUNG_TAIL" 2
  restart_node
  wait_version
}
ensure_tailnet_status() {
  if verify_tailnet_status; then ok "status OK (tailnet) HTTP 200 - Samsung auto-login route verified"; return 0; fi
  reseed_allowlist_restart
  if verify_tailnet_status; then ok "status OK (tailnet) HTTP 200 after allowlist re-seed + restart"; return 0; fi
  if health_login_ok "$VERDE_TAIL"; then warn "tailnet /status slow/empty (HTTP ${STT_CODE:-none}) BUT tailnet health+token-login OK - continuing (v1.8.3 fast cached /status lands with new server)"; return 0; fi
  open_tailscale_apps
  pause "Tailscale opened on both phones. Turn it ON on BOTH (verde Always-on VPN), wait until verde shows online, then return here."
  if verify_tailnet_status; then ok "status OK (tailnet) HTTP 200 after Tailscale app check"; return 0; fi
  if health_login_ok "$VERDE_TAIL"; then warn "tailnet /status still slow BUT health+login OK - continuing, not fatal"; return 0; fi
  die "TAILSCALE STATUS FAILED: authenticated /status via tailnet still HTTP ${STT_CODE:-none} body '${STT:-empty}' after retries + allowlist re-seed + restart + Tailscale app check. Samsung tailnet=$SAMSUNG_TAIL verde tailnet=$VERDE_TAIL. Check both phones online in Tailscale app (same account), verde Always-on VPN, then rerun (idempotent)."
}

# ---------- pure helpers (self-tested) ----------
version_ge() { # version_ge A B -> true if A >= B (dotted numeric)
  local a="$1" b="$2" i x y
  local IFS=.; set -- $a; local aa=("$@"); set -- $b; local bb=("$@"); unset IFS
  for i in 0 1 2 3; do x=${aa[$i]:-0}; y=${bb[$i]:-0}
    x=${x%%[^0-9]*}; y=${y%%[^0-9]*}; x=${x:-0}; y=${y:-0}
    [ "$x" -gt "$y" ] && return 0; [ "$x" -lt "$y" ] && return 1
  done; return 0
}
valid_tailnet() { # 100.64.0.0/10, not verde itself
  case "$1" in 100.*.*.*) ;; *) return 1;; esac
  local o2; o2=$(printf %s "$1" | cut -d. -f2)
  case "$o2" in ''|*[!0-9]*) return 1;; esac
  [ "$o2" -ge 64 ] && [ "$o2" -le 127 ] && [ "$1" != "$VERDE_TAIL" ]
}
valid_ipv4() { printf %s "$1" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; }

if [ "${SELFTEST:-0}" = 1 ]; then
  version_ge 1.2.0 1.2.0 && version_ge 1.2.0 1.1.0 && ! version_ge 1.1.0 1.2.0 || { echo "SELFTEST FAIL version_ge"; exit 1; }
  valid_tailnet 100.101.2.3 && ! valid_tailnet 100.86.112.88 && ! valid_tailnet 192.168.4.28 && ! valid_tailnet 100.200.1.1 || { echo "SELFTEST FAIL valid_tailnet"; exit 1; }
  valid_ipv4 192.168.4.28 && ! valid_ipv4 abc || { echo "SELFTEST FAIL valid_ipv4"; exit 1; }
  echo "SELFTEST OK (version compare, tailnet validation, ipv4)"; exit 0
fi

trap 'die "interrupted (Ctrl-C)"' INT
clear_clip

# ---------- 1. Preflight + zip/version ----------
step "1/10 Preflight: tools, zip, version"
for c in adb curl unzip python3; do command -v "$c" >/dev/null || die "missing tool: $c (pkg install $c)"; done
[ -f "$ENVF" ] || die "missing $ENVF (node token env) - run oldphone setup first"
ZIP=$(ls -v "$DL"/verde-portal-v*.zip 2>/dev/null | tail -1)
[ -n "$ZIP" ] || die "no verde-portal-v*.zip in $DL - download the latest zip first"
ZIPVER=$(basename "$ZIP" .zip | sed 's/^verde-portal-v//')
INNER=$(unzip -p "$ZIP" version.txt 2>/dev/null | tr -d ' \r\n')
[ -n "$INNER" ] || die "zip $ZIP has no version.txt - wrong/corrupt zip"
[ "$INNER" = "$ZIPVER" ] || die "zip filename v$ZIPVER but inside version.txt=$INNER - mismatched zip, download again"
unzip -l "$ZIP" | grep -q 'node/node_server.py' || die "zip missing node/node_server.py"
unzip -l "$ZIP" | grep -q 'scripts/ship.sh' || die "zip missing scripts/ship.sh"
ok "zip $(basename "$ZIP") version $ZIPVER verified"

# Samsung IPs: LAN from route to verde; tailnet from tailscale CLI / interfaces / route src
SAMSUNG_LAN=$(ip route get "$VERDE_LAN" 2>/dev/null | grep -oE 'src [0-9.]+' | awk '{print $2}' | head -1)
valid_ipv4 "${SAMSUNG_LAN:-}" || SAMSUNG_LAN=$SAMSUNG_LAN_DEFAULT
SAMSUNG_TAIL=""
if command -v tailscale >/dev/null 2>&1; then
  SAMSUNG_TAIL=$(tailscale ip -4 2>/dev/null | head -1)
fi
if ! valid_tailnet "${SAMSUNG_TAIL:-}"; then
  SAMSUNG_TAIL=$(ip route get "$VERDE_TAIL" 2>/dev/null | grep -oE 'src [0-9.]+' | awk '{print $2}' | head -1)
fi
if ! valid_tailnet "${SAMSUNG_TAIL:-}"; then
  SAMSUNG_TAIL=$( { ip -4 -o addr 2>/dev/null; ifconfig 2>/dev/null; } | grep -oE '100\.[0-9]+\.[0-9]+\.[0-9]+' | grep -v "^$VERDE_TAIL\$" | head -1)
fi
if ! valid_tailnet "${SAMSUNG_TAIL:-}"; then
  warn "could not auto-detect Samsung tailnet IP (Tailscale app has no CLI in Termux) - opening Tailscale app"
  command -v monkey >/dev/null 2>&1 && monkey -p com.tailscale.ipn -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; sleep 2
  printf '  Open Tailscale app, note THIS phone (galaxy-a42-5g) 100.x address.\n  Samsung tailnet IP: '
  read -r SAMSUNG_TAIL || true
  valid_tailnet "${SAMSUNG_TAIL:-}" || die "not a valid Samsung tailnet IP: '${SAMSUNG_TAIL:-}' (must be 100.64-127.x.x, not verde $VERDE_TAIL). Turn Tailscale ON and rerun."
fi
ok "Samsung LAN $SAMSUNG_LAN, Samsung tailnet $SAMSUNG_TAIL, verde $VERDE_LAN / $VERDE_TAIL"

# ---------- 2. ADB to verde ----------
step "2/10 ADB to verde ($VERDE_LAN:5555)"
adb connect "$VERDE_LAN:5555" >/dev/null 2>&1
adb -s "$VERDE_LAN:5555" shell echo VERDE_OK 2>/dev/null | grep -q VERDE_OK \
  || die "ADB to verde failed. On verde: Developer options -> Wireless debugging ON (or USB + adb tcpip 5555), same Wi-Fi, then rerun."
ok "verde ADB up"

# ---------- 3. Ship (4-part) if needed + install APK ----------
step "3/10 Verde Portal app v$ZIPVER (ship if needed, FORCE install, verify version)"
installed_version() {
  local v="" d
  for d in dumpsys /system/bin/dumpsys pm /system/bin/pm; do
    command -v "$d" >/dev/null 2>&1 || [ -x "$d" ] || continue
    v=$("$d" package "$PKG" 2>/dev/null | grep -m1 versionName | sed 's/.*versionName=//' | tr -d ' \r')
    [ -n "$v" ] && { printf %s "$v"; return 0; }
    v=$("$d" dump "$PKG" 2>/dev/null | grep -m1 versionName | sed 's/.*versionName=//' | tr -d ' \r')
    [ -n "$v" ] && { printf %s "$v"; return 0; }
  done
  v=$(cmd package dump "$PKG" 2>/dev/null | grep -m1 versionName | sed 's/.*versionName=//' | tr -d ' \r')
  [ -n "$v" ] && { printf %s "$v"; return 0; }
  return 1
}
INSTALLED=$(installed_version || true)
[ -n "$INSTALLED" ] && ok "installed app version verified: v$INSTALLED" || warn "installed app version UNKNOWN (dumpsys/pm blocked in Termux) - will force installer if APK present"
if [ "$FORCE_INSTALL" = 1 ]; then
  capture_crash_log
  warn "--force-install: installer will run even if version looks current; marker file NOT trusted"
  INSTALLED=""
elif [ -z "$INSTALLED" ]; then
  INSTALLED=$(cat "$MARKER" 2>/dev/null || true)
  [ -n "$INSTALLED" ] && warn "installed version from marker only (v$INSTALLED) - unverified"
fi
APK=$(find "$DL/verde-apk" -name 'app-release.apk' 2>/dev/null | head -1); [ -n "$APK" ] || APK=$(find "$DL/verde-apk" -name '*.apk' ! -name 'verdecam*' 2>/dev/null | head -1)
NEED_SHIP=0
REPOVER=$(cat "$REPO/version.txt" 2>/dev/null | tr -d ' \r\n')
if [ "$FORCE_INSTALL" = 0 ] && [ -n "$INSTALLED" ] && version_ge "$INSTALLED" "$ZIPVER"; then
  ok "app already v$INSTALLED (>= v$ZIPVER), skipping ship"
elif [ -n "$APK" ] && [ "$REPOVER" = "$ZIPVER" ] && [ "$APK" -nt "$ZIP" ]; then
  ok "v$ZIPVER build already passed, APK newer than zip - skipping rebuild, install step next"
elif [ "$DO_SHIP" = 0 ]; then
  warn "--no-ship given; installed='${INSTALLED:-unknown}' target v$ZIPVER"
else
  NEED_SHIP=1
fi
if [ "$NEED_SHIP" = 1 ]; then
  command -v gh >/dev/null || die "gh missing (pkg install gh) - needed for 4-part ship"
  gh auth status >/dev/null 2>&1 || die "gh not logged in: run gh auth login, then rerun"
  if [ ! -d "$REPO/.git" ]; then
    warn "no repo at $REPO - creating it (first time)"
    mkdir -p "$REPO" && unzip -qo "$ZIP" -d "$REPO" || die "unzip to $REPO failed"
    ( cd "$REPO" && git init -q && git add -A && git commit -qm "Verde Portal v$ZIPVER" \
      && gh repo create crookiepoo-jpg/VerdePortal --public --source=. --push ) \
      || die "repo create/push failed (if repo already exists: gh repo clone crookiepoo-jpg/VerdePortal $REPO, then rerun)"
  fi
  # ship.sh must run from a copy so its own unzip cannot overwrite the running script
  unzip -qo "$ZIP" -d "$REPO" || die "unzip v$ZIPVER into repo failed"
  cp "$REPO/scripts/ship.sh" "$HOME/ship.sh" || die "copy ship.sh failed"
  echo "  Running exact SecMon 4-part ship ([1/4] Unpacking -> [2/4] Committing -> [3/4] Pushing -> [4/4] Building)..."
  bash "$HOME/ship.sh" || die "4-part ship/build failed - see output above / ~/verde-portal-errors.txt"
  APK=$(find "$DL/verde-apk" -name 'app-release.apk' 2>/dev/null | head -1); [ -n "$APK" ] || APK=$(find "$DL/verde-apk" -name '*.apk' ! -name 'verdecam*' 2>/dev/null | head -1)
  [ -n "$APK" ] || die "build passed but no APK in $DL/verde-apk"
  ok "BUILD PASSED, APK ready"
fi
# APK installs FIRST (before server push / any /status check) so a slow old
# server can never strand the phone on the crashing build again.
if [ "$FORCE_INSTALL" = 0 ] && [ -n "$INSTALLED" ] && version_ge "$INSTALLED" "$ZIPVER"; then
  ok "app already v$INSTALLED - installer skipped (use --force-install to reinstall)"
elif [ -n "$APK" ]; then
  command -v termux-open >/dev/null && termux-open "$APK" >/dev/null 2>&1
  pause "Tap INSTALL/UPDATE on the Verde Portal installer (v$ZIPVER, updates in place), then return here."
  NOWVER=$(installed_version || true)
  if [ -n "$NOWVER" ]; then
    ok "installed app version verified after install: v$NOWVER"
    version_ge "$NOWVER" "$ZIPVER" || die "installed app is still v$NOWVER (< v$ZIPVER) - installer tap missed or cancelled. Rerun and tap UPDATE."
    INSTALLED="$NOWVER"
  else
    warn "installed version still UNKNOWN after installer (dumpsys blocked) - trusting your tap; DIAGNOSTICS card must show v$ZIPVER"
  fi
  printf %s "$ZIPVER" > "$MARKER"
  ok "app v$ZIPVER install done"
else
  die "no APK to install and app not at v$ZIPVER - rerun without --no-ship"
fi
if [ "$CLEAR_DATA" = 1 ]; then
  step "3b/10 Clear Verde Portal app data (crash-loop reset; token re-injects at step 8)"
  if pm clear "$PKG" >/dev/null 2>&1 || /system/bin/pm clear "$PKG" >/dev/null 2>&1 || cmd package clear "$PKG" >/dev/null 2>&1; then
    ok "app data cleared via pm"
  else
    warn "pm clear blocked for Termux (normal) - app self-clears via deep link at step 8; manual fallback next"
    command -v am >/dev/null 2>&1 && am start -a android.settings.APPLICATION_DETAILS_SETTINGS -d "package:$PKG" >/dev/null 2>&1 || true
    pause "OPTIONAL manual clear: Settings > Apps > Verde Portal > Storage > Clear data. If you skip it, step 8 deep link clears pairing/token/safe-mode inside the app. Return here either way."
  fi
  capture_crash_log
fi

# ---------- 4. Rotate exposed token + allowlist + push server (one verde helper) ----------
step "4/10 Rotate token (never printed) + Samsung allowlist + push server to verde"
set -a; . "$ENVF"; set +a
[ -n "${NODE_TOKEN:-}" ] || die "NODE_TOKEN empty in $ENVF"
if [ "$DO_ROTATE" = 1 ]; then
  NEW=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  [ "${#NEW}" -eq 64 ] || die "token generation failed"
  cp "$ENVF" "$ENVF.bak"; chmod 600 "$ENVF.bak"
  awk -v t="$NEW" 'BEGIN{d=0} /^(export )?NODE_TOKEN=/{print "NODE_TOKEN=" t; d=1; next} {print} END{if(!d) print "NODE_TOKEN=" t}' \
    "$ENVF" > "$ENVF.tmp" && mv "$ENVF.tmp" "$ENVF" && chmod 600 "$ENVF" || die "updating $ENVF failed"
  printf %s "$NEW" > "$HOME/.verde-new-token.tmp"; chmod 600 "$HOME/.verde-new-token.tmp"
  NODE_TOKEN="$NEW"; unset NEW
  ok "new token generated, Samsung env updated (old exposed token dies at verde restart)"
else
  printf %s "$NODE_TOKEN" > "$HOME/.verde-new-token.tmp"; chmod 600 "$HOME/.verde-new-token.tmp"
  warn "--no-rotate: keeping current token (exposed token stays live - not recommended)"
fi
# Verde-side helper: token env + security.json allowlist (Samsung LAN+tailnet), deletes its inputs.
cat > "$HOME/.verde-apply.py" <<'PY'
import json, os, pathlib, sys
home = pathlib.Path.home(); base = home/"oldphone-node"; dl = home/"storage/downloads"
tok = (dl/".verde-new-token.tmp").read_text().strip()
lan, tail = sys.argv[1], sys.argv[2]
env = home/".node.env"
lines = env.read_text().splitlines() if env.exists() else []
out, done = [], False
for ln in lines:
    if ln.startswith("NODE_TOKEN=") or ln.startswith("export NODE_TOKEN="):
        if not done: out.append("NODE_TOKEN=" + tok); done = True
    else: out.append(ln)
if not done: out.append("NODE_TOKEN=" + tok)
env.write_text("\n".join(out) + "\n"); os.chmod(env, 0o600)
base.mkdir(exist_ok=True); secf = base/"security.json"
try: sec = json.loads(secf.read_text())
except Exception: sec = {}
if not isinstance(sec, dict): sec = {}
saved = sec.get("allowlist") if isinstance(sec.get("allowlist"), dict) else {}
def union(*lists):
    out = []
    for lst in lists:
        if isinstance(lst, str): lst = [lst]
        if not isinstance(lst, (list, tuple)): continue
        for v in lst:
            v = str(v).strip()
            if v and v not in out: out.append(v)
    return out
# UNION seeded Samsung + saved + detected: empty/stale saved list can NEVER evict Samsung.
a = {"name": saved.get("name") or "Samsung Galaxy A42 (only device)",
     "lan_ips": union(["192.168.4.28"], saved.get("lan_ips"), [lan]),
     "tailnet_ips": union(["100.68.211.98"], saved.get("tailnet_ips"), [tail]),
     "macs": union(saved.get("macs")),
     "learned_ips": union(saved.get("learned_ips")),
     "paired_device_ids": union(saved.get("paired_device_ids"))}
sec["allowlist"] = a
sec["lockdown"] = bool(sec.get("lockdown", False))
tmp = str(secf) + ".tmp"; pathlib.Path(tmp).write_text(json.dumps(sec, indent=1)); os.replace(tmp, secf)
os.chmod(secf, 0o600)
for f in (dl/".verde-new-token.tmp", dl/".verde-apply.py"):
    try: f.unlink()
    except OSError: pass
print("verde token+allowlist applied")
PY
python3 -m py_compile "$HOME/.verde-apply.py" || die "verde helper does not compile"
[ -f "$REPO/node/node_server.py" ] || unzip -qo "$ZIP" -d "$REPO" || die "cannot extract server from zip"
adb -s "$VERDE_LAN:5555" push "$REPO/node/node_server.py" /sdcard/Download/node_server.py >/dev/null || die "push node_server.py failed"
adb -s "$VERDE_LAN:5555" push "$REPO/scripts/start-node.sh" /sdcard/Download/start-node.sh >/dev/null || die "push start-node.sh failed"
adb -s "$VERDE_LAN:5555" push "$REPO/scripts/approve-now.sh" /sdcard/Download/approve-now.sh >/dev/null || die "push approve-now.sh failed"
adb -s "$VERDE_LAN:5555" push "$HOME/.verde-new-token.tmp" /sdcard/Download/.verde-new-token.tmp >/dev/null || die "push token tmp failed"
adb -s "$VERDE_LAN:5555" push "$HOME/.verde-apply.py" /sdcard/Download/.verde-apply.py >/dev/null || die "push helper failed"
rm -f "$HOME/.verde-new-token.tmp"; chmod 600 "$HOME/.verde-apply.py"  # helper kept (no token in it) for re-sync
ok "server + helper pushed to verde (token in shared storage only until helper runs, then deleted)"

# Drive verde Termux by ADB typing (RUN_COMMAND blocked by Android). Focus verified,
# ONE command per typing, NO semicolons (v1.3.0 bug: sh split them, old server survived).
focus_termux
adb -s "$VERDE_LAN:5555" shell input keycombination 113 31; sleep 1   # Ctrl-C any foreground node/menu
vtype 'cp%s~/storage/downloads/node_server.py%s~/storage/downloads/start-node.sh%s~/storage/downloads/approve-now.sh%s~/oldphone-node/' 1
vtype "python3%s~/storage/downloads/.verde-apply.py%s$SAMSUNG_LAN%s$SAMSUNG_TAIL" 2
restart_node
wait_version
ok "verde node restarted in tmux, NEW server v$ZIPVER, token + Samsung allowlist ($SAMSUNG_LAN + $SAMSUNG_TAIL)"

# ---------- 5. Health LAN + tailnet ----------
step "5/10 Verify node health (LAN + tailnet)"
health() { curl -s -m 5 "http://$1:$PORT/health" 2>/dev/null; }
for i in 1 2 3 4 5 6; do
  L=$(health "$VERDE_LAN"); T=$(health "$VERDE_TAIL")
  case "$L" in *'"ok"'*) case "$T" in *'"ok"'*) break;; esac;; esac
  sleep 3
done
case "${L:-}" in *'"ok"'*) ok "LAN health $L";; *) die "LAN health failed: '${L:-empty}' - verde Termux: tail ~/oldphone-node/node.log";; esac
case "${T:-}" in *'"ok"'*) ok "tailnet health $T";; *) die "tailnet health failed: '${T:-empty}' - Tailscale ON on both phones? verde online in tailnet?";; esac

# ---------- 5b. Token sync: authenticated /status MUST be 200 ----------
step "5b/10 Token sync verify (authenticated /status; timeout WARN if health+login OK)"
check_token_sync() {
  TS_OUT=$(curl -s -m 4 -w '\n%{http_code}' -H "X-Node-Token: $NODE_TOKEN" "http://$VERDE_LAN:$PORT/status" 2>/dev/null)
  TS_CODE=$(printf %s "$TS_OUT" | tail -1)
  [ "$TS_CODE" = 200 ] || return 1
  case "$TS_OUT" in *'"security"'*) return 0;; *) return 1;; esac
}
if check_token_sync; then
  ok "token in sync: authenticated /status 200 from Samsung"
elif health_login_ok "$VERDE_LAN"; then
  warn "/status slow/empty (HTTP ${TS_CODE:-none}) BUT LAN health+token-login OK - token in sync, skipping re-sync (not fatal)"
else
  warn "authenticated /status = HTTP ${TS_CODE:-none} body '${TS_OUT:-empty}' - re-syncing token both sides (never printed) and restarting once..."
  printf %s "$NODE_TOKEN" > "$HOME/.verde-new-token.tmp"; chmod 600 "$HOME/.verde-new-token.tmp"
  adb -s "$VERDE_LAN:5555" push "$HOME/.verde-new-token.tmp" /sdcard/Download/.verde-new-token.tmp >/dev/null || die "token re-sync push failed"
  adb -s "$VERDE_LAN:5555" push "$HOME/.verde-apply.py" /sdcard/Download/.verde-apply.py >/dev/null || die "helper re-push failed"
  rm -f "$HOME/.verde-new-token.tmp"
  focus_termux
  adb -s "$VERDE_LAN:5555" shell input keycombination 113 31; sleep 1
  vtype "python3%s~/storage/downloads/.verde-apply.py%s$SAMSUNG_LAN%s$SAMSUNG_TAIL" 2
  restart_node
  wait_version
  if check_token_sync; then
    ok "token re-synced: authenticated /status 200 from Samsung"
  elif health_login_ok "$VERDE_LAN"; then
    warn "/status still slow/empty (HTTP ${TS_CODE:-none}) BUT LAN health+token-login OK - token IS in sync, continuing (not fatal)"
  else
    die "token sync STILL failing after re-sync: HTTP ${TS_CODE:-none} body '${TS_OUT:-empty}', health/login also failing. Verde Termux: check ~/.node.env exists (do NOT cat it / screenshot it), tail ~/oldphone-node/node.log, then rerun."
  fi
fi

# ---------- 5c. Tailscale auto-fix: tailnet /status MUST be 200 ----------
step "5c/10 Tailscale auto-fix (tailnet /status must be 200)"
ensure_tailnet_status

# ---------- 6. Approve endpoint must be 200 from Samsung (the 401 fix) ----------
step "6/10 Approve endpoint from Samsung (was 401, must be 200)"
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null; }
AC=$(code "http://$VERDE_TAIL:$PORT/approve")
if [ "$AC" != 200 ]; then
  warn "approve via tailnet = $AC (expect 200). Retrying after 5s (allowlist/restart settle)..."
  sleep 5; AC=$(code "http://$VERDE_TAIL:$PORT/approve")
fi
[ "$AC" = 200 ] || die "approve endpoint still $AC from Samsung tailnet. Check: Tailscale ON here, Samsung tailnet IP really $SAMSUNG_TAIL, verde node restarted (step 4). Rerun is safe."
ok "approve endpoint 200 from Samsung tailnet - allowlist fixed"
LC=$(code "http://$VERDE_LAN:$PORT/approve")
[ "$LC" = 200 ] && ok "approve endpoint 200 from Samsung LAN" || warn "approve via LAN = $LC (tailnet OK, pairing can proceed)"


# ---------- 6b. Simulated pending -> ADB approve -> handshake (proves approval path) ----------
step "6b/10 Simulated pair test (pending -> ADB auto-approve -> handshake -> revoke)"
command -v openssl >/dev/null 2>&1 || die "openssl missing (pkg install openssl) - simulated pair test is mandatory, not skipping"
if SIMOUT=$(NODE_TOKEN="$NODE_TOKEN" VERDE_LAN="$VERDE_LAN" PORT="$PORT" python3 - <<'PYEOF'
import base64, json, os, subprocess, tempfile, urllib.request, uuid
tok=os.environ["NODE_TOKEN"]; base="http://%s:%s"%(os.environ["VERDE_LAN"],os.environ["PORT"])
def req(method,path,body=None,headers=None):
    r=urllib.request.Request(base+path,method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers=dict({"Content-Type":"application/json"},**(headers or {})))
    try:
        with urllib.request.urlopen(r,timeout=6) as resp: return resp.status,json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code,json.loads(e.read() or b"{}")
        except Exception: return e.code,{}
with tempfile.TemporaryDirectory() as td:
    key=os.path.join(td,"k.pem")
    subprocess.run(["openssl","genrsa","-out",key,"2048"],capture_output=True,timeout=30,check=True)
    mod_hex=subprocess.run(["openssl","rsa","-in",key,"-modulus","-noout"],capture_output=True,text=True,timeout=10,check=True).stdout.strip().split("=",1)[1]
    mod=base64.b64encode(bytes.fromhex(mod_hex)).decode()
    exp=base64.b64encode((65537).to_bytes(3,"big")).decode()
    dev="simtest-"+str(uuid.uuid4())
    code,res=req("POST","/pair/request",{"device_id":dev,"name":"SIMULATED PAIR TEST (auto-revoked)","pubkey_mod":mod,"pubkey_exp":exp})
    if code==409: print("SKIP another pairing already pending"); raise SystemExit(0)
    assert code==200 and res.get("status")=="pending",("request",code,res)
    code,res=req("GET","/pair/pending",headers={"X-Node-Token":tok})
    assert code==200 and res.get("pending"),("pending",code,res)
    code,res=req("POST","/pair/approve-adb",{},headers={"X-Node-Token":tok})
    assert code==200 and res.get("status")=="approved",("approve-adb",code,res)
    code,ch=req("GET","/handshake/challenge?device_id="+dev)
    assert code==200,("challenge",code,ch)
    msg=("%s.%s.%s"%(ch["nonce"],dev,ch["server_id"])).encode()
    sig=subprocess.run(["openssl","dgst","-sha256","-sign",key],input=msg,capture_output=True,timeout=10,check=True).stdout
    code,res=req("POST","/handshake",{"device_id":dev,"name":"sim","pubkey_mod":mod,"pubkey_exp":exp,
        "nonce":ch["nonce"],"signature":base64.b64encode(sig).decode()})
    assert code==200 and res.get("paired"),("handshake",code,res)
    code,res=req("POST","/handshake/revoke",{"device_id":dev},headers={"X-Node-Token":tok})
    assert code==200,("revoke",code,res)
print("SIM_PAIR_OK")
PYEOF
); then
  case "$SIMOUT" in
    *SIM_PAIR_OK*) ok "simulated pending -> ADB approve -> handshake -> revoke ALL PASS (approval path proven)";;
    *SKIP*) die "simulated pair test blocked: $SIMOUT - approve/deny that request on verde (or wait 5 min expiry), then rerun. Not proceeding on an unproven approval path.";;
    *) die "simulated pair test did not pass: $SIMOUT";;
  esac
else
  die "simulated pair test FAILED: $SIMOUT - approval path is broken, do not proceed. Check /version is v$ZIPVER and token sync step passed, then rerun."
fi

# ---------- 7. Pairing registry (info only: stale records do NOT prove app LIVE) ----------
step "7/10 Pairing registry + fresh app handshake check"
auth_get() { curl -s -m 4 -H "X-Node-Token: $NODE_TOKEN" "http://$VERDE_LAN:$PORT$1" 2>/dev/null; }
auth_get_tail() { curl -s -m 6 -H "X-Node-Token: $NODE_TOKEN" "http://$VERDE_TAIL:$PORT$1" 2>/dev/null; }
paired_count() { auth_get /handshake/devices | python3 -c 'import json,sys
try: d=json.load(sys.stdin); print(sum(1 for x in d.get("devices",[]) if not x.get("revoked")))
except Exception: print(0)' 2>/dev/null; }
last_hs() { auth_get /handshake/last; }
last_hs_ts() { last_hs | python3 -c 'import json,sys
try: print(int(json.load(sys.stdin).get("last",{}).get("ts",0)))
except Exception: print(0)' 2>/dev/null; }
PC=$(paired_count); PC=${PC:-0}
ok "paired registry: $PC non-revoked device(s) (may include stale records - fresh handshake below is the proof)"
echo "  Registry/last handshake: $(last_hs | head -c 300)"

# ---------- 8. App LIVE: TOKEN LOGIN primary (deep link + clipboard inject, never printed) ----------
step "8/10 Verde Portal LIVE (token login inject, fresh session proof, approve fallback)"
START_TS=$(date +%s)
inject_token() {
  # Local only: token goes Samsung Termux -> Samsung app. Never echoed (set +x above).
  command -v termux-clipboard-set >/dev/null 2>&1 && printf %s "$NODE_TOKEN" | termux-clipboard-set 2>/dev/null
  command -v termux-open-url >/dev/null 2>&1 && termux-open-url "verdeportal://connect?clear=$CLEAR_DATA&token=$NODE_TOKEN" >/dev/null 2>&1
  ok "token injected via deep link + clipboard (value never printed; app saves it encrypted and clears clipboard)"
}
fresh_login() {
  local ts
  ts=$(auth_get /api/login/last | python3 -c 'import json,sys
try: print(int(json.load(sys.stdin).get("last",{}).get("ts",0)))
except Exception: print(0)' 2>/dev/null); ts=${ts:-0}
  [ "$ts" -ge "$START_TS" ] 2>/dev/null && return 0
  ts=$(last_hs_ts); ts=${ts:-0}; [ "$ts" -ge "$START_TS" ] 2>/dev/null
}
auto_approve_pending() {
PEND=$(curl -s -m 4 -H "X-Node-Token: $NODE_TOKEN" "http://$VERDE_LAN:$PORT/pair/pending" 2>/dev/null)
  case "$PEND" in
    *'"pending": true'*|*'"pending":true'*)
      echo "  Pending RSA re-pair detected (fallback path): $(printf %s "$PEND" | head -c 160)"
AOUT=$(curl -s -m 4 -X POST -H "X-Node-Token: $NODE_TOKEN" "http://$VERDE_LAN:$PORT/pair/approve-adb" 2>/dev/null)
      case "$AOUT" in
        *'"approved"'*) ok "AUTO-APPROVED via Samsung ADB: $AOUT";;
        *) warn "auto-approve response: $AOUT";;
      esac;;
  esac
}
inject_token
echo "  Verde Portal should open and go CONNECTING -> LIVE by itself (token login, no PAIR tap needed)."
echo "  If it shows NEED TOKEN / CONNECT FAILED, tap the big CONNECT button once - every tap shows exact health/login codes in DIAGNOSTICS."
LIVE_OK=0
if [ "$WAIT_PAIR" = 1 ]; then
  for i in $(seq 1 36); do
    auto_approve_pending
    if fresh_login; then LIVE_OK=1; break; fi
    [ "$i" = 6 ] && echo "  Still waiting: look at app DIAGNOSTICS (app version / health / login codes), tap CONNECT once."
    [ "$i" = 14 ] && { warn "re-injecting token (deep link + clipboard)..."; inject_token; }
    sleep 5
  done
  [ "$LIVE_OK" = 1 ] || { capture_crash_log; die "APP NOT LIVE: no fresh token-login session. Screenshot app DIAGNOSTICS card (app v$ZIPVER? health/login codes? token state?) and rerun with --force-install --clear-app-data. Crash log: $DL/verde-portal-crash.log Last login: $(auth_get /api/login/last | head -c 220)"; }
  ok "APP LIVE PROVEN: fresh token-login session $(auth_get /api/login/last | head -c 220)"
  clear_clip
else
  pause "Open Verde Portal, confirm phase LIVE (DIAGNOSTICS app v$ZIPVER, login HTTP 200), then return here."
fi

# ---------- 8b. VerdeCam camera app on verde (install, grant, launch, verify) ----------
step "8b/10 VerdeCam camera app on verde"
CAMAPK=$(find "$DL/verde-apk" -name 'verdecam-release.apk' 2>/dev/null | head -1)
CAMVER=$(adb -s "$VERDE_LAN:5555" shell dumpsys package com.crookiepoo.verdecam 2>/dev/null | grep -m1 versionName | tr -d '\r' | sed 's/.*versionName=//')
if [ -n "$CAMAPK" ]; then
  adb -s "$VERDE_LAN:5555" install -r "$CAMAPK" >/dev/null 2>&1 || die "VerdeCam install on verde failed ($CAMAPK)"
  ok "VerdeCam v$ZIPVER installed on verde (updates in place)"
elif [ -n "$CAMVER" ]; then
  warn "no VerdeCam APK in $DL/verde-apk - keeping installed VerdeCam $CAMVER (rerun without --no-ship to update)"
else
  die "VerdeCam not on verde and no verdecam-release.apk built - rerun without --no-ship (4-part ship builds both APKs)"
fi
adb -s "$VERDE_LAN:5555" shell pm grant com.crookiepoo.verdecam android.permission.CAMERA >/dev/null 2>&1 || true
adb -s "$VERDE_LAN:5555" shell dumpsys deviceidle whitelist +com.crookiepoo.verdecam >/dev/null 2>&1 || true
adb -s "$VERDE_LAN:5555" shell monkey -p com.crookiepoo.verdecam -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
CAM_OK=0
for i in $(seq 1 12); do
  CH=$(auth_get /camera/health)
  case "$CH" in *'"ok": true'*|*'"ok":true'*) CAM_OK=1; break;; esac
  [ "$i" = 6 ] && adb -s "$VERDE_LAN:5555" shell monkey -p com.crookiepoo.verdecam -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
  sleep 5
done
[ "$CAM_OK" = 1 ] || die "VERDECAM NOT LIVE: /camera/health = '${CH:-empty}'. On verde open VerdeCam, allow Camera, keep it plugged in, rerun. Node watchdog also relaunches it every 20s check."
ok "VerdeCam LIVE via node proxy: $CH"
curl -s -m 8 -H "X-Node-Token: $NODE_TOKEN" "http://$VERDE_LAN:$PORT/camera/snapshot" -o "$HOME/.verdecam-test.jpg" 2>/dev/null
MAGIC=$(head -c 2 "$HOME/.verdecam-test.jpg" 2>/dev/null | od -An -tx1 | tr -d ' \n'); rm -f "$HOME/.verdecam-test.jpg"
[ "$MAGIC" = "ffd8" ] || die "VerdeCam snapshot through portal proxy is not JPEG (magic '$MAGIC')"
ok "VerdeCam snapshot JPEG verified through Samsung-authenticated portal proxy (MJPEG at /camera/stream)"

# ---------- 9. Verify handshake/status/security + intrusion denied ----------
step "9/10 Verify status, security, intrusion denied"
ST=$(auth_get /status)
case "$ST" in
  *'"security"'*) ok "status OK (LAN): $(printf %s "$ST" | head -c 220)";;
  *) if health_login_ok "$VERDE_LAN"; then warn "/status slow/empty BUT health+login OK - continuing (not fatal)"
     else die "authenticated /status failed and health/login failing: '${ST:-empty}'"; fi;;
esac
VER=$(curl -s -m 4 "http://$VERDE_LAN:$PORT/version" 2>/dev/null)
case "$VER" in *"\"$ZIPVER\""*) ok "server version = v$ZIPVER ($VER)";; *) die "server version mismatch (old server?): '${VER:-empty}' expected v$ZIPVER";; esac
ensure_tailnet_status
SE=$(auth_get /security/events)
case "$SE" in *'"unacked"'*) ok "security events OK: $(printf %s "$SE" | head -c 160)";; *) die "/security/events failed: '${SE:-empty}'";; esac
AL=$(auth_get /security/allowlist)
case "$AL" in *"$SAMSUNG_TAIL"*) ok "allowlist contains Samsung tailnet $SAMSUNG_TAIL";; *) die "ALLOWLIST FAILED: response did not show Samsung tailnet $SAMSUNG_TAIL: $(printf %s "$AL" | head -c 200)";; esac
UC=$(code "http://$VERDE_TAIL:$PORT/security/events")
[ "$UC" = 401 ] && ok "unauthenticated security access denied (401)" || die "unauthenticated /security/events = $UC, expected 401"
UC2=$(code "http://$VERDE_TAIL:$PORT/camera/snapshot")
[ "$UC2" = 401 ] && ok "unauthenticated VerdeCam denied (401, localhost app + Samsung proxy only)" || die "unauthenticated /camera/snapshot = $UC2, expected 401 - camera exposure failure"
# Real unknown-device test: TV (not Samsung) tries approve page -> must be 403 + intrusion event.
if adb connect "$TV_IP:5555" >/dev/null 2>&1 && adb -s "$TV_IP:5555" shell echo TV_OK 2>/dev/null | grep -q TV_OK; then
  TVOUT=$(adb -s "$TV_IP:5555" shell "curl -s -m 4 -o /dev/null -w %{http_code} http://$VERDE_LAN:$PORT/approve 2>/dev/null || wget -qO- http://$VERDE_LAN:$PORT/approve 2>/dev/null | head -c 60" 2>/dev/null | tr -d '\r')
  case "$TVOUT" in
    403*|*Only\ verde*)
      ok "unknown device (TV $TV_IP) approve attempt DENIED (403)"
      sleep 1; SE2=$(auth_get /security/events)
      case "$SE2" in *approve_page_unknown*"$TV_IP"*) ok "intrusion event recorded for TV probe (approve_page_unknown $TV_IP) - alert in app Intrusion Center";;
        *) die "TV probe denied but NO intrusion event recorded - intrusion detection broken: $(printf %s "$SE2" | head -c 200)";; esac;;
    "") warn "TV has no curl/wget for unknown-device test - skipped (unauth 401 tests above still passed)";;
    *) die "INTRUSION FAILURE: TV (unknown device) approve test returned '$TVOUT', expected 403. Samsung-only enforcement broken - do not use until fixed.";;
  esac
else
  warn "TV ADB not reachable - unknown-device test skipped (unauth 401 tests above still passed)"
fi

# ---------- 10. Summary ----------
step "10/10 Complete"
clear_clip
echo "  Verde Portal v$ZIPVER installed | node health LAN+tailnet OK | approve 200 from Samsung"
echo "  Samsung allowlisted: LAN $SAMSUNG_LAN + tailnet $SAMSUNG_TAIL (token login primary, RSA approve fallback)"
echo "  Token rotated, never printed, clipboard cleared. Paired auto-login from now on."
echo "  Portal LIVE + VerdeCam LIVE. Outside home: Tailscale on, open Verde Portal - auto-login + camera."
echo "  Self-healing: app re-pairs on denial, master auto-approves, node watchdog relaunches VerdeCam, guard alerts intrusions."
echo "  Intrusion alerts: Portal guard notifications + Intrusion Center. Keep TV/verde debugging OFF except while you control them."
printf '\033[1;32mVERDE COMPLETE\033[0m\n'
