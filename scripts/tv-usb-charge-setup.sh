#!/data/data/com.termux/files/usr/bin/bash
# Verde charges off BeyondTV5 USB + TV Agent LAN integration. Run on Samsung Termux.
# Usage: bash ~/downloads/tv-usb-charge-setup.sh [--check]
set -u
VERDE=192.168.4.26:5555; TV=192.168.4.23:5555; SAMSUNG=192.168.4.28
CHECK=0; [ "${1:-}" = "--check" ] && CHECK=1
say(){ printf '\n== %s ==\n' "$*"; }
say "1/6 Physical setup (do this first)"
cat <<'TXT'
- Plug verde into the TV USB port marked HDD / USB 3.0 if present (usually 900mA; plain USB 2.0 = 500mA, may only maintain, not gain, while camera+node run).
- Short, thick, known-good charge cable. Avoid hubs/splitters. Verde screen OFF, camera/node only.
- Honest limit: software cannot make the TV supply USB power. Many TVs cut USB in standby.
  If standby test fails: use AC adapter, or TV settings > Power/Energy > USB power in standby ON if offered.
TXT
say "2/6 ADB reachability"
adb connect $VERDE >/dev/null 2>&1; adb connect $TV >/dev/null 2>&1
adb -s $VERDE shell echo VERDE_OK 2>/dev/null || echo "WARN verde ADB down (enable wireless debugging on verde)"
adb -s $TV shell echo TV_OK 2>/dev/null || echo "WARN TV ADB down (TV off or debugging off - notifications still work outbound)"
say "3/6 Verde battery / charging source (dumpsys)"
adb -s $VERDE shell dumpsys battery 2>/dev/null | grep -E "level|status|AC powered|USB powered|Wireless powered|temperature|health" || echo "no dumpsys (verde ADB down)"
echo "USB powered: true + level rising over 10 min = TV USB is feeding verde."
say "4/6 Verde keep-alive settings"
if [ $CHECK = 0 ]; then
  adb -s $VERDE shell settings put global stay_on_while_plugged_in 7 2>/dev/null
  for p in com.termux com.termux.api com.termux.boot com.crookiepoo.verdecam com.crookiepoo.verdeportal; do
    adb -s $VERDE shell dumpsys deviceidle whitelist +$p >/dev/null 2>&1
    adb -s $VERDE shell cmd appops set $p RUN_IN_BACKGROUND allow >/dev/null 2>&1
  done
  adb -s $VERDE shell am start -n com.termux/.app.TermuxActivity >/dev/null 2>&1; sleep 2
  adb -s $VERDE shell input text 'termux-wake-lock' 2>/dev/null; adb -s $VERDE shell input keyevent 66 2>/dev/null
  echo "stay-on-plugged + battery whitelist set; wake-lock typed into verde Termux (one session)."
  echo "Boot: Termux:Boot must have ~/.termux/boot/start-node.sh on verde (verde-complete installs it)."
else echo "--check: no changes made"; fi
say "5/6 LAN integration endpoints"
curl -s -m 5 http://192.168.4.26:8788/health; echo " <- verde node"
curl -s -m 5 http://$SAMSUNG:8787/health; echo " <- TV Agent receiver (Samsung)"
curl -s -m 5 http://$SAMSUNG:8787/lan-status | head -c 600; echo; echo " <- TV+verde LAN status"
echo "Dashboard: http://$SAMSUNG:8787/dashboard   Portal: http://100.86.112.88:8788/login"
say "6/6 Standby USB power test"
cat <<'TXT'
1) Note verde battery % above. 2) Turn TV OFF (standby) 5 minutes. 3) Run: bash ~/downloads/tv-usb-charge-setup.sh --check
   USB powered: true in standby = TV feeds verde 24/7. false = standby USB is cut; verde runs on battery
   until TV on (alerts fire: not charging / low / TV off). Fix = AC adapter or TV USB-standby setting.
TXT
