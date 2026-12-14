#!/data/data/com.termux/files/usr/bin/bash
# push-all.sh — one command: newest Verde Portal zip + newest TV Agent zip + TV-USB charge setup.
# Exact SecMon 4-part ship inside each repo. No token printed. Rerun-safe:
# a failed stage stops the rest and names itself; fix that stage, rerun this.
set -u
export GH_PAGER=cat
D="$HOME/downloads"
# Generic: always newest downloaded zip, so a version bump never strands push-all.
VZ=$(ls -v "$D"/verde-portal-v*.zip 2>/dev/null | tail -1)
TZ=$(ls -v "$D"/tv-agent-v*.zip 2>/dev/null | tail -1)
VVER=$(basename "$VZ" .zip 2>/dev/null | sed 's/^verde-portal-v//')
TVER=$(basename "$TZ" .zip 2>/dev/null | sed 's/^tv-agent-v//')
die(){ echo; echo "STOPPED: $*"; echo "Nothing after this stage ran. Fix the line above, then rerun: bash ~/downloads/push-all.sh"; exit 1; }
step(){ printf '\n\033[1;32m== %s ==\033[0m\n' "$*"; }

step "0/5 Preflight: exact zips + repos (no guessing, no stale builds)"
[ -n "$VZ" ] && [ -f "$VZ" ] || die "no verde-portal-v*.zip in ~/downloads — download the newest Verde Portal zip first"
[ -n "$TZ" ] && [ -f "$TZ" ] || die "no tv-agent-v*.zip in ~/downloads — download the newest TV Agent zip first"
[ "$(unzip -p "$VZ" version.txt 2>/dev/null | tr -d ' \r\n')" = "$VVER" ] || die "$VZ filename v$VVER does not match version.txt inside — re-download it"
[ "$(unzip -p "$TZ" version.txt 2>/dev/null | tr -d ' \r\n')" = "$TVER" ] || die "$TZ filename v$TVER does not match version.txt inside — re-download it"
[ -d "$D/verde-portal/.git" ] || die "~/downloads/verde-portal is not the VerdePortal git repo — do not unzip over it, tell Bodhi"
[ -d "$D/tv-agent/.git" ] || die "~/downloads/tv-agent is not the TVAgent git repo — do not unzip over it, tell Bodhi"
command -v gh >/dev/null || die "gh not found in Termux"
command -v adb >/dev/null || die "adb not found in Termux"
echo "zips verified: Verde Portal v$VVER ($VZ), TV Agent v$TVER ($TZ); both repos present"

# Fresh helpers FROM the new zips, so an old verde-complete.sh can't verify
# against the wrong version. Ship scripts copied out so unzipping a repo
# never overwrites the script that is running.
unzip -p "$VZ" scripts/verde-complete.sh > "$D/verde-complete.sh" || die "could not extract verde-complete.sh from Verde v$VVER zip"
unzip -p "$VZ" scripts/ship.sh > "$HOME/ship-verde.sh" || die "could not extract Verde ship.sh"
unzip -p "$TZ" scripts/ship.sh > "$HOME/ship-tv.sh" || die "could not extract TV ship.sh"
unzip -p "$TZ" scripts/tv-usb-charge-setup.sh > "$D/tv-usb-charge-setup.sh" || die "could not extract tv-usb-charge-setup.sh"
unzip -p "$VZ" scripts/verde-partition.sh > "$D/verde-partition.sh" 2>/dev/null || true
unzip -p "$VZ" scripts/verde-partition-helper.py > "$D/verde-partition-helper.py" 2>/dev/null || true
chmod +x "$D/verde-complete.sh" "$HOME/ship-verde.sh" "$HOME/ship-tv.sh" "$D/tv-usb-charge-setup.sh" "$D/verde-partition.sh" 2>/dev/null || true
bash -n "$D/verde-complete.sh" "$HOME/ship-verde.sh" "$HOME/ship-tv.sh" "$D/tv-usb-charge-setup.sh" || die "a helper script failed syntax check — do not run it, tell Bodhi"

step "1/5 Verde Portal v$VVER — 4-part ship (unpack/commit/push/build)"
bash "$HOME/ship-verde.sh" || die "Verde ship/build failed (errors copied to clipboard by ship.sh)"

step "2/5 Verde complete — FORCE install APK first, clear crash-loop data, push node, verify LIVE (no token rotation)"
bash "$D/verde-complete.sh" --no-rotate --force-install --clear-app-data || die "verde-complete failed — screenshot its last lines for Bodhi"

step "2b/5 Verde logical server partition (standard phone quiet, rollback recorded)"
if [ -f "$D/verde-partition.sh" ]; then bash "$D/verde-partition.sh" || die "verde-partition failed — screenshot its last lines for Bodhi"
else echo "no partition script in this zip — skipped"; fi

step "3/5 TV Agent v$TVER — 4-part ship, then ADB install+configure on BeyondTV5, receiver on this phone"
bash "$HOME/ship-tv.sh" || die "TV Agent ship/ADB install failed (errors copied to clipboard by ship.sh)"

step "4/5 TV-USB charging setup for verde"
bash "$D/tv-usb-charge-setup.sh" || die "tv-usb-charge-setup failed — screenshot its last lines for Bodhi"

step "5/5 Final health check"
printf 'verde node : '; curl -s -m 5 http://192.168.4.26:8788/health || echo "no answer on LAN"
echo
printf 'TV receiver: '; curl -s -m 5 http://192.168.4.28:8787/health || echo "no answer"
echo
echo
echo "ALL DONE: Verde Portal v$VVER + TV Agent v$TVER pushed, installed, configured."
echo "Standby test still yours: TV off 5 min, then: bash ~/downloads/tv-usb-charge-setup.sh --check"
echo "USB powered: true = TV feeds verde 24/7. false = standby cuts USB, use AC adapter."
