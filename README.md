## v1.8.4 — Fast cached /status + crash-loop breaker
- Root cause of step-5b HTTP 000: /status synchronously ran battery/TV/partition on the request thread; curl timed out and verde-complete died before installing the new APK. Now a background thread refreshes a status snapshot every 2s; /status /lan /power /tv /partition serve it instantly (status_age_ms/status_stale). Battery/TV sub-call timeouts <1s. Threaded server, daemon threads.
- verde-complete: /status timeout is WARN not fatal when health+token-login OK (5b/5c/9); --force-install/--clear-app-data actually wired (were parsed, never used); APK force-installs FIRST, installed version verified after, marker never trusted under force; crash log captured to ~/downloads/verde-portal-crash.log; clear via pm or app deep-link self-clear, token re-injected.
- Portal: uncaught-crash recorder, guarded startup with safe screen, repeated crashes/stream failures -> persistent snapshot-only SAFE MODE with Retry-stream button. push-all runs --force-install --clear-app-data.
- Cumulative on v1.8.2 (compute + partition). One command: `bash ~/downloads/push-all.sh`

## v1.8.0 — Server compute offload
- Verde node (Termux Python, stdlib only) does frame analytics: 16x12 motion grid, frame differencing, scene change, brightness/contrast, sharpness/blur estimate, connected-component motion bounding boxes, timeline + motion event snapshots (pruned 50).
- VerdeCam serves tiny 128x96 grayscale on localhost only; Portal draws motion boxes, shows verde CPU/load/temp/compute ms, SERVER COMPUTE / COMPUTE BOOST / RAW STREAM toggle. Adaptive compute fps + camera-mode recommendation under load/heat; motion alerts carry snapshot link. Samsung-only.

# Verde Portal

High-end portal app for the verde old-phone node (VerdeCam camera app + Wi-Fi signals + server).
Auto-discovers verde tailnet-first (`100.86.112.88:8788`), LAN fallback (`192.168.4.26:8788`),
mutual handshake auto-login both ends. No Cloudflare, no port-forward, no placeholders.

## Handshake / pairing (both ends recognize each other)
- App generates an RSA-2048 device key in Android Keystore + a device ID.
- Verde (`node/node_server.py`) has a persistent server ID + fingerprint and a paired-device
  registry (`~/oldphone-node/paired.json`, 600).
- First pairing: `scripts/install-portal.sh` reads the node token locally from
  `~/.oldphone-node.env` (never printed, never in this zip), generates a pairing QR and opens
  `verdeportal://pair?token=…` in the app. App proves token possession via HMAC proof
  (token itself is not sent to verde) and registers its public key. Token is then stored
  AES-GCM Keystore-encrypted in the app.
- Every later login: verde issues a nonce challenge; app signs it with its Keystore private
  key; verde verifies against the registered public key and issues a session. No token sent.
- App pins verde's fingerprint; a changed fingerprint shows a WARNING and refuses silent login.
- Revoke: app **Revoke pairing** (marks device revoked on verde + clears app), or delete the
  device from `paired.json` on verde. Revoked devices get 403.
- Existing `/login` portal, header/query token auth, snapshot/wifi/status/events preserved.

## Ship / install (exact SecMon 4-part)
First time create the repo, then ship:
```bash
cd ~/downloads && unzip -qo verde-portal-v1.0.zip && cd verde-portal && git init -q && git add -A && git commit -qm "Verde Portal v1.0" && gh repo create crookiepoo-jpg/VerdePortal --public --source=. --push
cp scripts/ship.sh ~/ship.sh && bash ~/ship.sh
```
Ship shows [1/4] Unpacking → [2/4] Committing → [3/4] Pushing → [4/4] Building, downloads the
APK artifact and opens the installer. Stable committed debug keystore: every version updates
in place, pairing/prefs survive. Keys blank by design.

After installing the APK:
```bash
bash ~/downloads/verde-portal/scripts/install-portal.sh
```
That pushes the handshake server to verde via ADB, restarts the node in tmux, verifies
LAN + tailnet health + challenge, generates the pairing QR locally, and opens the app to
auto-pair + auto-login.

## Outside network
Connect Tailscale on the viewing phone, open Verde Portal — it finds verde on the tailnet and
handshakes automatically. Without VPN the portal is unreachable from the internet.

## Security
Token never embedded in zip/APK/chat. Pairing QR/deep link contains the token: keep private,
delete the QR after pairing. LAN/tailnet only, never port-forward 8788. Household camera notice.

## v1.1 Samsung-only + intrusion alerts (critical)
Only Cody's Samsung Galaxy A42 may contact verde/portal/TV via ADB or developer tools.
- Strong identity = paired RSA device key. IP/MAC allowlist entries are spoofable hints:
  Samsung LAN `192.168.4.28` default; Samsung tailnet IP is learned automatically on a
  successful paired handshake; add MAC/tailnet IP in Intrusion Center allowlist if desired.
- Verde monitor alerts immediately (Samsung receiver POST + app guard notification) on:
  unknown ADB :5555 connection to verde, unknown IP probing/using portal :8788, failed
  login/handshake, revoked device, correct token from unknown device (denied), new Henson
  BSSID (evil-twin suspect), TV ADB :5555 opening, unknown online Tailscale peer (if CLI).
- Honest limits: Android TV cannot list ADB clients; verde can only see TV ADB reachability
  and its own sockets (Android may hide other apps' sockets). Best TV defence: keep TV
  debugging OFF except while the Samsung is controlling it. `scripts/lockdown.sh` closes
  verde + TV ADB-over-TCP from the Samsung.
- LOCKDOWN in app: revokes sessions, disables token login, paired Samsung app only.
  Then rotate token (guidance shown) and run lockdown.sh.


## v1.2 Single APPROVE pairing
Open Verde Portal on the Samsung: it auto-discovers verde (tailnet first) and auto-requests pairing. Verde pops its approve screen (or open http://100.86.112.88:8788/approve from the Samsung / http://127.0.0.1:8788/approve on verde). One huge **APPROVE** button shows device name, key fingerprint and IP; expires in 2 minutes, one pending at a time, Deny below. Tap APPROVE and the app auto-completes the RSA handshake and logs in — no token, QR or clipboard. Only the allowlisted Samsung can request; only verde/Samsung with the page's one-time token can approve/deny; every request alerts + audits. If a token was ever shown in a screenshot/clipboard suggestion, rotate it after pairing (update ~/.node.env on verde + ~/.oldphone-node.env on Samsung, restart node; paired RSA login is unaffected).


## Pairing v1.3 (approval overhaul)
1. Samsung: open Verde Portal, tap **PAIR — APPROVE ON VERDE** (LAN first, 5-minute window, live countdown in app).
2. Approve any ONE way — first wins:
   - Tap **✓ APPROVE** on verde's approve screen (static page, no flicker/reload), or
   - Run `bash ~/downloads/verde-complete.sh --no-rotate` on the Samsung: it detects the pending request and auto-approves via ADB fallback, or
   - On verde Termux: `bash ~/oldphone-node/approve-now.sh`.
3. App auto-completes RSA handshake + login. Pending state survives node restarts.
Only the Samsung (allowlisted LAN/tailnet + paired RSA key) can request/approve; unknown attempts are denied + intrusion-alerted.

## v1.4 VerdeCam + LIVE self-heal
One command after downloading zip + verde-complete.sh to ~/downloads:
```bash
bash ~/ship.sh && bash ~/downloads/verde-complete.sh --no-rotate
```
4-part ship builds Verde Portal + VerdeCam APKs. Master installs VerdeCam on verde
(ADB, camera grant, battery whitelist), opens portal, auto-approves any re-pair,
and requires a FRESH handshake + VerdeCam health/JPEG before declaring complete.
VerdeCam binds localhost only; portal proxies camera after Samsung auth.
No verde browser approve screen anywhere in the flow.

## v1.7.2 camera latency boost
- MJPEG stream in Portal (latest-frame only, no snapshot polling backlog), BOOST 640p/Q55/15fps, BALANCED 960p/Q70/10fps, QUALITY 720p/Q85/5fps toggle.
- VerdeCam frame-drop throttle, TCP_NODELAY, wake lock, urgent-display thread, AE/AF lock option, fps/latency/mode readout.
- Honest: no hardware overclock; thermal (>40C) and low-battery auto-throttle protects verde.

## v1.8.1 Logical server partition (old phone split, no root)
Verde is split logically: **server side** (`~/oldphone-node/server/{state,logs,
snapshots,events,backups,tmp}`, 700, 512MB quota, 5MB log rotation, separate
600 credential files, node :8788 Samsung-allowlist only, VerdeCam
127.0.0.1:8081 only) vs **standard phone** (account sync off, DND on,
heads-up off, curated social/media apps `pm disable-user` — reversible,
VerdeCam home). Portal shows SERVER PARTITION + STANDARD PHONE cards;
authed `GET /partition` + `status.partition`.
Honest limits: true disk repartition/root is NOT done (wipe/brick risk, no
gain); a work/secondary user is probed but not used (it strands Termux +
VerdeCam camera/boot without device-owner enrolment). No kernel firewall
without root — allowlist is enforced in the node + intrusion alerts.
```bash
bash ~/downloads/verde-partition.sh            # apply (push-all runs this)
bash ~/downloads/verde-partition.sh --verify
bash ~/downloads/verde-partition.sh --backup   # secrets-free tarball to Samsung
bash ~/downloads/verde-partition.sh --rollback # standard side restored, data kept
```
