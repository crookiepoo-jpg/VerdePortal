#!/data/data/com.termux/files/usr/bin/bash
# verde-partition.sh — logical server partition for the verde old phone.
# Runs on the SAMSUNG in Termux, drives verde over ADB. No root, no wipe,
# no true disk repartition (that risks bricking/wiping verde for zero gain:
# Android app sandbox + separate storage/credentials/ports is the safe split).
#
#   bash ~/downloads/verde-partition.sh              apply partition
#   bash ~/downloads/verde-partition.sh --verify     verify only
#   bash ~/downloads/verde-partition.sh --backup     server-partition backup to Samsung
#   bash ~/downloads/verde-partition.sh --rollback   restore standard side (data kept)
#   bash ~/downloads/verde-partition.sh --dry-run    print plan, change nothing
#   bash ~/downloads/verde-partition.sh --work-profile-check
set -u
VERDE_LAN="${VERDE_LAN:-192.168.4.26}"
ADB="${ADB:-adb}"
MODE=apply
case "${1:-}" in
  --verify) MODE=verify;; --backup) MODE=backup;; --rollback) MODE=rollback;;
  --dry-run) MODE=dry;; --work-profile-check) MODE=wp;; "") MODE=apply;;
  *) echo "unknown option $1"; exit 2;;
esac
[ "$VERDE_LAN" = "192.168.4.23" ] && { echo "STOP: that is the TV, not verde"; exit 1; }
D="$HOME/downloads"; ROLLBACK="$HOME/.verde-partition-rollback.json"
HELPER_SRC=""
for c in "$D/verde-partition-helper.py" "$D/verde-portal/scripts/verde-partition-helper.py" \
         "$(dirname "$0")/verde-partition-helper.py"; do
  [ -f "$c" ] && { HELPER_SRC="$c"; break; }
done
die(){ echo; echo "STOPPED: $*"; exit 1; }
ok(){ printf '\033[1;32m  OK\033[0m %s\n' "$*"; }
warn(){ printf '\033[1;33m  WARN\033[0m %s\n' "$*"; }
step(){ printf '\n\033[1;32m== %s ==\033[0m\n' "$*"; }
vsh(){ "$ADB" -s "$VERDE_LAN:5555" shell "$@" 2>/dev/null | tr -d '\r'; }

# Standard-phone apps that have no business running on a server node.
# Reversible (pm disable-user), recorded exactly, rollback re-enables them.
# Protected forever: Termux/API/Boot/Widget, VerdeCam, Verde Portal,
# Tailscale, Settings, keyboard, launcher fallback, Play services.
CURATED="com.facebook.katana com.facebook.orca com.instagram.android com.twitter.android
com.zhiliaoapp.musically com.ss.android.ugc.trill com.snapchat.android com.whatsapp
org.telegram.messenger com.discord com.spotify.music com.netflix.mediaclient
com.google.android.youtube com.google.android.gm com.android.chrome
com.google.android.apps.maps com.google.android.apps.docs com.google.android.apps.photos
com.google.android.apps.messaging com.samsung.android.messaging com.amazon.mShop.android.shopping
com.ebay.mobile com.pinterest com.reddit.frontpage com.linkedin.android com.twitch.android.tv
com.hulu.plus com.disney.disneyplus com.hbo.hbonow com.peacocktv.peacockandroid"
PROTECTED="com.termux com.termux.api com.termux.boot com.termux.widget com.crookiepoo.verdecam
com.crookiepoo.verdeportal com.tailscale.ipn com.android.settings com.google.android.gms"

connect_verde(){
  "$ADB" connect "$VERDE_LAN:5555" >/dev/null 2>&1
  vsh echo VERDE_OK | grep -q VERDE_OK || die "ADB to verde ($VERDE_LAN:5555) failed. Verde: Wireless debugging ON, same Wi-Fi, rerun."
  ok "ADB verde $VERDE_LAN ($(vsh getprop ro.product.model))"
}
work_profile_probe(){
  step "Work profile / secondary user probe"
  vsh pm list users
  echo "max users: $(vsh cmd user get-max-supported-users)"
  echo "Decision: app-sandbox partition on user 0. A secondary/work user would"
  echo "strand Termux+VerdeCam (camera, boot, wake-lock, ADB typing all break"
  echo "across users without device-owner enrolment). Sandbox split gives the"
  echo "isolation without breaking the camera/node."
}
focus_termux(){
  vsh input keyevent 224 >/dev/null 2>&1
  "$ADB" -s "$VERDE_LAN:5555" shell monkey -p com.termux -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
  sleep 2
  local foc; foc=$(vsh dumpsys window windows | grep -iE 'mCurrentFocus|mFocusedApp' | head -2)
  case "$foc" in *termux*) return 0;; esac
  foc=$(vsh dumpsys activity activities | grep -iE 'topResumedActivity|mResumedActivity' | head -2)
  case "$foc" in *termux*) return 0;; esac
  die "Verde Termux not foreground — open Termux on verde, rerun. (Typing would go to the wrong app.)"
}
type_helper(){ # one command, NO semicolons (verde sh splits them)
  focus_termux
  "$ADB" -s "$VERDE_LAN:5555" shell input keycombination 113 31 >/dev/null 2>&1; sleep 1
  "$ADB" -s "$VERDE_LAN:5555" shell input text "python3%s~/storage/downloads/verde-partition-helper.py%s$1" >/dev/null 2>&1
  "$ADB" -s "$VERDE_LAN:5555" shell input keyevent 66 >/dev/null 2>&1
  sleep 3
}
push_helper(){
  [ -n "$HELPER_SRC" ] || die "verde-partition-helper.py not found in ~/downloads — download the newest Verde zip / run push-all"
  "$ADB" -s "$VERDE_LAN:5555" push "$HELPER_SRC" /sdcard/Download/verde-partition-helper.py >/dev/null \
    || die "push partition helper to verde failed"
}
partition_curl(){
  [ -f "$HOME/.oldphone-node.env" ] || return 1
  ( set -a; . "$HOME/.oldphone-node.env"; set +a
    curl -s -m 6 -H "X-Node-Token: ${NODE_TOKEN:-}" "http://$VERDE_LAN:8788/partition" )
}

if [ "$MODE" = dry ]; then
  step "DRY RUN — logical partition plan (nothing changed)"
  echo "Server side : ~/oldphone-node/server/{state,logs,snapshots,events,backups,tmp} 700"
  echo "Credentials : ~/.node.env + paired/security.json 600, excluded from backup"
  echo "Ports       : node 8788 Samsung-allowlist only; VerdeCam 127.0.0.1:8081 only; ADB 5555 monitored"
  echo "Quota       : 512MB partition, 5MB log rotation, prune backups/snapshots/tmp only"
  echo "Standard    : account sync OFF, DND on, heads-up off, curated social/media apps disabled (reversible)"
  echo "Home        : VerdeCam as home (server kiosk-ish), previous home recorded for rollback"
  echo "Preserved   : Termux/API/Boot, VerdeCam, Verde Portal, Tailscale, Settings, keyboard, camera"
  echo "NOT done    : root, disk repartition, wipe, work-profile move (breaks camera/boot)"
  echo "Curated disable candidates:"; echo "$CURATED" | tr ' ' '\n' | sed 's/^/  /'
  exit 0
fi

connect_verde
[ "$MODE" = wp ] && { work_profile_probe; exit 0; }

if [ "$MODE" = verify ]; then
  step "Verify partition"
  echo "users:"; vsh pm list users
  echo "home: $(vsh cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME | tail -1)"
  echo "auto_sync=$(vsh settings get global auto_sync) zen_mode=$(vsh settings get global zen_mode)"
  echo "disabled curated apps:"; vsh pm list packages -d | sed 's/^package:/  /' | head -40
  echo "node health: $(curl -s -m 5 "http://$VERDE_LAN:8788/health")"
  echo "partition: $(partition_curl || echo 'unavailable (node old version or token env missing)')"
  ok "verify done (camera/node untouched)"
  exit 0
fi

if [ "$MODE" = backup ]; then
  step "Server-partition backup (secrets excluded) -> Samsung"
  push_helper; type_helper backup
  NAME=$(vsh ls -t /sdcard/Download/verde-server-partition-backup-*.tar.gz | head -1 | xargs -n1 basename 2>/dev/null)
  [ -n "$NAME" ] || die "backup file not found on verde Download — check verde Termux output"
  "$ADB" -s "$VERDE_LAN:5555" pull "/sdcard/Download/$NAME" "$D/$NAME" >/dev/null || die "adb pull backup failed"
  vsh rm "/sdcard/Download/$NAME" >/dev/null 2>&1
  sha256sum "$D/$NAME" 2>/dev/null || shasum -a 256 "$D/$NAME"
  ok "backup saved: ~/downloads/$NAME (verde shared-storage copy deleted)"
  exit 0
fi

if [ "$MODE" = rollback ]; then
  step "Rollback standard side (partition data kept)"
  [ -f "$ROLLBACK" ] || die "no rollback record at $ROLLBACK — nothing recorded to restore"
  python3 - "$ROLLBACK" <<'PY' > "$HOME/.verde-partition-restore.txt"
import json,sys
r=json.load(open(sys.argv[1]))
for p in r.get("disabled_apps",[]): print("enable",p)
for k,v in (r.get("settings") or {}).items():
    if v not in (None,"","null"): print("setting",k,v)
if r.get("previous_home"): print("home",r["previous_home"])
PY
  while read -r kind a b; do
    case "$kind" in
      enable) vsh pm enable "$a" >/dev/null; echo "  re-enabled $a";;
      setting) vsh settings put global "$a" "$b" >/dev/null; echo "  restored $a=$b";;
      home) vsh cmd package set-home-activity --user 0 "$a" >/dev/null; echo "  home restored $a";;
    esac
  done < "$HOME/.verde-partition-restore.txt"
  push_helper; type_helper rollback
  echo "node health: $(curl -s -m 5 "http://$VERDE_LAN:8788/health")"
  ok "rollback done — standard apps/settings/home restored, server data kept"
  exit 0
fi

# ---------- APPLY ----------
step "1/5 Probe users (work profile decision)"
USERS=$(vsh pm list users); echo "$USERS"
MAXU=$(vsh cmd user get-max-supported-users); echo "max users: ${MAXU:-unknown}"
echo "Using app-sandbox partition on user 0 (work user would break camera/boot)."

step "2/5 Capture rollback record (first apply only)"
PREV_HOME=$(vsh cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME | tail -1)
INSTALLED=$(vsh pm list packages -3 | sed 's/^package://')
DISABLE=""
for p in $CURATED; do
  case " $PROTECTED " in *" $p "*) continue;; esac
  echo "$INSTALLED" | grep -qx "$p" && DISABLE="$DISABLE $p"
done
if [ ! -f "$ROLLBACK" ]; then
  PREV_HOME="$PREV_HOME" DISABLE="$DISABLE" \
  S_AUTO_SYNC="$(vsh settings get global auto_sync)" \
  S_ZEN="$(vsh settings get global zen_mode)" \
  S_HEADS="$(vsh settings get global heads_up_notifications_enabled)" \
  S_STAY="$(vsh settings get global stay_on_while_plugged_in)" \
  S_TIMEOUT="$(vsh settings get system screen_off_timeout)" \
  python3 - <<'PY'
import json,os,pathlib
r={"previous_home":os.environ.get("PREV_HOME",""),
   "disabled_apps":os.environ.get("DISABLE","").split(),
   "settings":{"auto_sync":os.environ.get("S_AUTO_SYNC",""),
               "zen_mode":os.environ.get("S_ZEN",""),
               "heads_up_notifications_enabled":os.environ.get("S_HEADS",""),
               "stay_on_while_plugged_in":os.environ.get("S_STAY","")}}
p=pathlib.Path.home()/".verde-partition-rollback.json"
p.write_text(json.dumps(r,indent=1)); os.chmod(p,0o600)
print("rollback record saved (600)")
PY
else
  ok "rollback record already exists — original standard side preserved"
fi

step "3/5 Standard side quiet: sync off, DND, disable curated apps"
vsh settings put global auto_sync 0 >/dev/null
vsh settings put global zen_mode 1 >/dev/null
vsh settings put global heads_up_notifications_enabled 0 >/dev/null
vsh settings put global stay_on_while_plugged_in 3 >/dev/null
vsh cmd notification set_dnd on >/dev/null 2>&1 || true
N=0
for p in $DISABLE; do
  if vsh pm disable-user --user 0 "$p" | grep -qi disabled; then echo "  disabled $p"; N=$((N+1));
  else warn "could not disable $p (left as-is)"; fi
done
ok "sync off, DND on, $N standard apps disabled (reversible)"

step "4/5 Server side priority: whitelist, camera, home"
for p in com.termux com.termux.api com.termux.boot com.crookiepoo.verdecam com.crookiepoo.verdeportal com.tailscale.ipn; do
  vsh dumpsys deviceidle whitelist "+$p" >/dev/null 2>&1 || true
done
vsh pm grant com.crookiepoo.verdecam android.permission.CAMERA >/dev/null 2>&1 || true
vsh cmd appops set com.crookiepoo.verdecam CAMERA allow >/dev/null 2>&1 || true
if vsh cmd package set-home-activity --user 0 com.crookiepoo.verdecam/.MainActivity | grep -qiE 'success|home'; then
  ok "home = VerdeCam (server kiosk-ish; previous home in rollback record)"
else
  warn "could not set VerdeCam home (launcher kept — partition still applies)"
fi

step "5/5 Server partition layout + verify (camera/node preserved)"
DISABLE="$DISABLE" USERS="$USERS" MAXU="${MAXU:-}" PREV_HOME="$PREV_HOME" python3 - <<'PY'
import json,os,pathlib
meta={"version":"1.8.2",
 "standard_side":{"sync_off":True,"dnd":True,"heads_up_off":True,
   "disabled_apps":os.environ.get("DISABLE","").split(),
   "previous_home":os.environ.get("PREV_HOME","")},
 "work_profile":{"probed":True,"max_users":os.environ.get("MAXU",""),
   "decision":"app-sandbox on user 0; secondary user would break Termux/VerdeCam camera+boot"}}
p=pathlib.Path.home()/".verde-partition-meta.json"
p.write_text(json.dumps(meta,indent=1)); os.chmod(p,0o600)
PY
push_helper
"$ADB" -s "$VERDE_LAN:5555" push "$HOME/.verde-partition-meta.json" /sdcard/Download/.verde-partition-meta.json >/dev/null \
  || die "push partition meta failed"
rm -f "$HOME/.verde-partition-meta.json"
type_helper apply
sleep 2
echo "node health: $(curl -s -m 5 "http://$VERDE_LAN:8788/health")"
P=$(partition_curl || true)
case "$P" in *'"enabled": true'*|*'"enabled":true'*) ok "partition LIVE: $P";;
  *) warn "partition endpoint: ${P:-empty} — if node is pre-v1.8.2, run push-all then rerun this script";;
esac
echo
echo "PARTITION APPLIED: server side isolated, standard side quiet."
echo "Backup:   bash ~/downloads/verde-partition.sh --backup"
echo "Rollback: bash ~/downloads/verde-partition.sh --rollback"
