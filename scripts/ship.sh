#!/data/data/com.termux/files/usr/bin/bash
export GH_PAGER=cat
# Run a copy of this file (cp ~/downloads/verde-portal/scripts/ship.sh ~/ship.sh) so unzipping never overwrites the running script.
cd ~/downloads/verde-portal || exit 1
D=~/downloads
MAX=${1:-4}
ERR=~/verde-portal-errors.txt

cleanup() {
  [ -n "$ZIP" ] || return
  ls -v $D/verde-portal-v*.zip | head -n -1 | xargs -r rm -v
  rm -fv $D/verde-portal-release*.zip $D/verde-portal-matrix.zip
  ls -t $D/verde-portal-*.pcap 2>/dev/null | tail -n +2 | xargs -r rm -v
}
push() {
  for i in 1 2 3; do git push --progress && return 0; echo "push failed ($i/3), retrying..."; sleep $((i*5)); done
  return 1
}
runid() {
  for i in $(seq 1 20); do
    if [ "$NEW" = 1 ]; then
      ID=$(gh run list --workflow=build.yml --commit "$(git rev-parse HEAD)" --limit 1 --json databaseId -q '.[0].databaseId' 2>/dev/null)
    else
      ID=$(gh run list --workflow=build.yml --limit 1 --json databaseId -q '.[0].databaseId' 2>/dev/null)
    fi
    [ -n "$ID" ] && return 0
    sleep 6
  done
  return 1
}

step() { printf '\n\033[1;32m[%s]\033[0m %s\n' "$1" "$2"; }
notify() { command -v termux-notification >/dev/null && termux-notification -t "Verde Portal build" -c "$1" 2>/dev/null; }

# Live progress: prints elapsed time, steps done and the step running now.
watch_run() {
  local id=$1 t0=$(date +%s) line st dn tot cur
  while :; do
    line=$(gh run view "$id" --json status,jobs -q '.status + "|" + ([.jobs[0].steps[]? | select(.status=="completed")] | length | tostring) + "|" + ([.jobs[0].steps[]?] | length | tostring) + "|" + (([.jobs[0].steps[]? | select(.status=="in_progress") | .name][0]) // "queued")' 2>/dev/null)
    IFS='|' read -r st dn tot cur <<< "$line"
    now=$(( $(date +%s) - t0 ))
    printf '\r\033[K  %02d:%02d  steps %s/%s  >> %s' $((now/60)) $((now%60)) "${dn:-0}" "${tot:-?}" "${cur:-waiting}"
    [ "$st" = completed ] && break
    sleep 5
  done
  echo
  [ "$(gh run view "$id" --json conclusion -q .conclusion 2>/dev/null)" = success ]
}

tag_release() {
  [ "$VER" = "retry" ] && return 0
  local v; v=$(cat version.txt 2>/dev/null); [ -n "$v" ] || return 0
  if git tag -f "v$v" >/dev/null 2>&1 && git push -q -f origin "v$v" >/dev/null 2>&1; then
    echo "Tagged v$v for the in-app update channel (a release build starts on GitHub)."
  fi
}

ZIP=$(ls -v $D/verde-portal-v*.zip 2>/dev/null | tail -1)
if [ -n "$ZIP" ]; then
  VER=$(basename "$ZIP" .zip); step "1/4" "Unpacking $VER"
  unzip -qo "$ZIP" || { echo "unzip failed"; exit 1; }
else
  VER="retry"; echo "No zip found. Rebuilding current code."
fi

step "2/4" "Committing"
if [ -f scripts/repoguard.sh ]; then bash scripts/repoguard.sh fix || { echo "Nothing was committed or pushed."; exit 1; }; fi
git add -A
if git commit -qm "$VER"; then NEW=1; git show --stat --format='  %h %s' HEAD | tail -n 12; else NEW=0; echo "  nothing changed, rebuilding current code"; fi
step "3/4" "Pushing to GitHub"
push || { echo "Push failed 3 times. Check: gh auth status"; exit 1; }
if [ "$NEW" = 0 ]; then gh workflow run build.yml >/dev/null 2>&1; sleep 10; fi

step "4/4" "Building on GitHub (up to $MAX attempts)"
for n in $(seq 1 $MAX); do
  echo "-- attempt $n/$MAX --"
  runid || { echo "No build started."; exit 1; }
  echo "  run $ID  $(gh run view "$ID" --json url -q .url 2>/dev/null)"
  if watch_run "$ID"; then
    printf '\033[1;32mBUILD PASSED\033[0m  run %s\n' "$ID"
    notify "Build passed"; tag_release; cleanup
    rm -rf ~/downloads/verde-apk; gh run download "$ID" -n verde-portal-release -D ~/downloads/verde-apk 2>/dev/null
    APK=$(find ~/downloads/verde-apk -name 'app-release.apk' | head -1); [ -n "$APK" ] || APK=$(find ~/downloads/verde-apk -name '*.apk' ! -name 'verdecam*' | head -1)
    CAMAPK=$(find ~/downloads/verde-apk -name 'verdecam-release.apk' | head -1)
    if [ -z "$APK" ] || [ -z "$CAMAPK" ]; then echo "BUILD PASSED but artifact incomplete: portal='${APK:-missing}' verdecam='${CAMAPK:-missing}'"; exit 1; fi
    echo "APK: $APK"; echo "VerdeCam APK: $CAMAPK"
    command -v termux-open >/dev/null && termux-open "$APK"
    echo "Install it, then: bash ~/downloads/verde-complete.sh --no-rotate"
    exit 0
  fi
  printf '\033[1;31mBUILD FAILED\033[0m, reading the log...\n'; notify "Build failed"
  gh run view "$ID" --log-failed 2>&1 | sed -E 's/^[^\t]+\t[^\t]+\t[^ ]+ //' > $HOME/.verde-portal-fail.log

  if grep -qE "(^|[[:space:]])e: " $HOME/.verde-portal-fail.log; then
    grep -E "(^|[[:space:]])e: |What went wrong" -A2 $HOME/.verde-portal-fail.log | head -80 > $ERR
    echo "Kotlin errors (saved to $ERR):"; head -30 $ERR
    command -v termux-clipboard-set >/dev/null && termux-clipboard-set < $ERR && echo "Copied to clipboard. Paste it to Claude."
    exit 2
  fi

  CH=0
  if grep -q "useAndroidX" $HOME/.verde-portal-fail.log && ! grep -q useAndroidX gradle.properties 2>/dev/null; then
    echo 'android.useAndroidX=true' >> gradle.properties; CH=1; fi
  if grep -qE "OutOfMemory|Java heap" $HOME/.verde-portal-fail.log; then
    sed -i 's/-Xmx[0-9]*g/-Xmx4g/' gradle.properties; CH=1; fi
  if [ "$CH" = 1 ]; then
    echo "Applied a known fix. Pushing..."
    git add -A && git commit -qm "Auto-fix build (attempt $n)" && push || exit 1
    NEW=1; continue
  fi

  if grep -qiE "Could not (resolve|GET|HEAD)|timed out|Connection reset|Temporary failure|50[23] " $HOME/.verde-portal-fail.log; then
    echo "Looks like a network hiccup. Rebuilding..."
    gh workflow run build.yml >/dev/null 2>&1; sleep 10; NEW=0; continue
  fi

  tail -40 $HOME/.verde-portal-fail.log > $ERR
  echo "Unknown failure. Last lines saved to $ERR:"; tail -15 $ERR
  command -v termux-clipboard-set >/dev/null && termux-clipboard-set < $ERR && echo "Copied to clipboard."
  exit 3
done
echo "Still failing after $MAX attempts. See $HOME/.verde-portal-fail.log"; exit 1
