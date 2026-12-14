# Changelog
## v1.8.4 — Fast cached /status + crash-loop breaker
- /status background snapshot (2s refresh), instant handler, age/stale flags; battery/TV timeouts <1s; threaded daemon server.
- verde-complete: status timeout warn-not-fatal if health+login OK; force-install/clear-data wired; APK first + version verify; crash log capture.
- Portal crash guard + snapshot-only safe mode. push-all force-installs + clears.

## v1.8.2 — Merge: server compute (v1.8.0) + logical partition (v1.8.1)
- Cumulative merge of both parallel builds on v1.7.2: all compute + partition features preserved, /status carries both compute and partition, version synced 1.8.2 everywhere, push-all generic newest + partition stage.

## v1.8.0 — Server compute offload
- Verde node (Termux Python, stdlib only) does frame analytics: 16x12 motion grid, frame differencing, scene change, brightness/contrast, sharpness/blur estimate, connected-component motion bounding boxes, timeline + motion event snapshots (pruned 50).
- VerdeCam serves tiny 128x96 grayscale on localhost only; Portal draws motion boxes, shows verde CPU/load/temp/compute ms, SERVER COMPUTE / COMPUTE BOOST / RAW STREAM toggle. Adaptive compute fps + camera-mode recommendation under load/heat; motion alerts carry snapshot link. Samsung-only.

## v1.8.1 — Logical server partition (verde split from standard phone)
- Server partition layout ~/oldphone-node/server/{state,logs,snapshots,events,backups,tmp} 700, 512MB quota, 5MB log rotation, prune disposable only; separate 600 credentials excluded from backup; start-node resource limits.
- Standard side quiet via ADB: sync off, DND, heads-up off, curated social/media apps disable-user (exact rollback record), VerdeCam home, server apps battery-whitelisted. Termux/VerdeCam/Portal/Tailscale/Settings preserved.
- Work-profile probed, app-sandbox chosen (secondary user breaks camera/boot); no root/disk repartition/wipe. Portal SERVER PARTITION + STANDARD PHONE cards, /partition endpoint, web GUI card. Push-all runs partition stage. Backup/verify/rollback/dry-run modes.
## v1.5.0 — Radical simplify: token-login primary, PAIR no-op killed
## v1.7.2 crash-proof MJPEG
- Strict bounded MJPEG parser: malformed header/length/JPEG/dimensions rejected, reusable frame buffer, sampled RGB_565 decode, OOM contained, snapshot fallback, no crash loop. Push-all picks newest zip.

- ROOT CAUSE: master token fallback literally opened verdeportal://pair?token=<redacted> (placeholder never substituted), and app depended on fragile RSA pairing/approve. Both removed as primary path.
- App: CONNECT button always visible/enabled; every tap increments counter, shows phase/detail + elapsed, restart-on-retap. Token priority deep-link > saved-encrypted (commit-persisted) > clipboard auto-read; clipboard cleared after login. Health LAN/tailnet + exact login HTTP code/error shown. DIAGNOSTICS card: app version, endpoint, health/login codes, token state, device id, fingerprint. RSA APPROVE pairing demoted to fallback button.
- Server: POST /api/login JSON token -> session cookie (Samsung allowlist only, rate-limited, lockdown/unknown/wrong codes, intrusion alerts), GET /api/login/last fresh-session proof for master. Token session is Samsung admin identity for intrusion center.
- Master: injects real token via deep link + clipboard (local only, never printed), force-install + installed-version verify (dumpsys/pm/cmd), --force-install/--clear-app-data options, fresh token-login proof required, camera/intrusion verify unchanged.
## v1.4.6 — Robust audit fix-all (compile/test/runtime)
- Unit-test crash: canonB64/token/sign now java.util.Base64 (android.util.Base64 stubs throw on JVM tests).
- Server version synced 1.4.6 (was 1.4.0 vs version.txt 1.4.5: master version verify would fail).
- Camera mode actually wired: MainActivity auto-detects verde -> CameraScreen; manifest CAMERA/FGS-camera/WAKE_LOCK + CamService/CamBootReceiver declared; FGS camera type; permission guard.
- YUV stride-correct NV21 conversion; analyzer always closes frames; executor shutdown; fps rebind.
- VerdeCam: reopen stacking guard, supported JPEG size selection, socket/executor cleanup, JSON-escaped status, correct HTTP reasons.
- Motion diffScore tiny-array denominator; connect() race guard; AlertService FGS-from-boot guard.
- Node: safe Content-Length, cached /wifi (no 30s stall), stream double-response guard, security-ack makedirs.
- Master: stale APK no longer skips ship; ship verifies BOTH portal+VerdeCam APKs in artifact.
## v1.4.0 — VerdeCam camera app + LIVE auto-login self-heal (camera NOT deleted)
- NEW VerdeCam app (verdecam module, com.crookiepoo.verdecam) installed on verde by master script via ADB: Camera2 JPEG capture, foreground camera service START_STICKY, boot receiver, stale-frame/error/disconnect reopen, HTTP restart loop. Binds 127.0.0.1:8081 ONLY; node proxies /camera/health|snapshot|stream after Samsung session+allowlist auth. Camera never directly LAN/tailnet reachable.
- Node watchdog checks VerdeCam every 20s, relaunches it if down/stale (rate-limited, logged). Portal shows VERDECAM LIVE snapshot via proxy; MJPEG at /camera/stream; termux snapshot is fallback only.
- AUTO-LOGIN FIX: master no longer counts stale paired-registry records as "already paired" (root cause of STANDBY/no-login: registry had 2 devices, current app identity denied handshake_denied). Master opens app and requires a FRESH handshake (/handshake/last) after script start, auto-approves re-pair via ADB, token deep-link fallback local-only never printed, fails loud naming app phase otherwise.
- App self-heals: handshake denial codes (unknown_device/key_mismatch/bad_signature/revoked/challenge_expired/fingerprint mismatch) clear stale paired flag and auto re-pair; revoked/dead key gets fresh device id + RSA key. Device id commit-persisted. Canonical modulus/exponent encoding both ends (sign-byte mismatch class eliminated). Errors name exception+code, never "null".
- Verde browser/Google approve screen dependence REMOVED: server no longer auto-opens it, master/install never open it. ADB auto-approve primary, CLI flag fallback, page remains emergency-only.
- 4-part ship builds BOTH APKs (portal + VerdeCam, same stable keystore, updates in place); master installs portal on Samsung + VerdeCam on verde, grants camera, battery-whitelists, verifies camera health + JPEG snapshot through authenticated proxy + unauth 401.
## 1.0
- Verde Portal Compose app: tailnet-first auto-discovery, live camera, VPN/network/battery/Wi-Fi/motion/uptime cards, events/login audit, Tailscale deep link, reconnect, copy portal URL, revoke.
- Mutual handshake: RSA Keystore device key, verde server fingerprint pinning, paired-device registry, nonce challenge-response, session issue, revocation.
- One-time QR/deep-link pairing from local env token; token Keystore-encrypted, never embedded.
- Server: /handshake/challenge, /handshake, /handshake/revoke, /handshake/devices added; existing portal/endpoints preserved.
- Exact SecMon 4-part ship.sh, stable committed keystore, updates in place.
## 1.1.0
- CRITICAL Samsung-only access: allowlist (Samsung LAN 192.168.4.28, tailnet IP learned on paired RSA handshake, MAC hints) enforced on token/session auth; non-Samsung denied + intrusion alert.
- Intrusion monitor on verde: ADB :5555 connections, unknown portal IPs/probes, failed login/handshake, revoked-device attempts, evil-twin Henson BSSID, TV ADB exposure state, Tailscale unknown peers if CLI present.
- Immediate alerts: POST to Samsung receiver 192.168.4.28:8787 + Verde Portal foreground guard service (15s poll, high-importance notification, boot restart, no cloud/FCM).
- App Intrusion Center: critical banner, alerts list, acknowledge, allowlist view, LOCKDOWN (revoke sessions, token login off, paired Samsung only) + scripts/lockdown.sh disables verde/TV ADB tcpip.
- Server: /security/events, /security/ack, /security/allowlist, /security/lockdown (paired-key only for admin). Pairing/token preserved on update.
## 1.2.0
- Single APPROVE button pairing: app auto-discovers verde and auto-requests pairing (or tap Pair); verde shows one huge APPROVE screen (device/name/key fingerprint/IP, 2-min expiry, one pending, Deny below); tap APPROVE -> app auto-completes RSA handshake/login. No token typing/clipboard/QR.
- Server: /pair/request /pair/status /pair/approve /pair/deny + local-only /approve page (verde/Samsung allowlist only, one-time approve token, rate limit, intrusion alert + Samsung notification on request, full audit).
- Samsung-only intrusion/lockdown, stable keystore, 4-part ship preserved; pairing/token preserved on update.
## 1.2.1
- FIX Pair button dead: blocking HTTP was called on Android main thread (NetworkOnMainThreadException, silently caught). http/httpBitmap now suspend on Dispatchers.IO. LAN-first endpoint order (tailnet fallback), busy guard against double-taps/concurrent auto-pair, visible requesting/waiting/denied/expired/failed status + retry label in pair card.
- Server: Samsung LAN 192.168.4.28 + tailnet 100.68.211.98 seeded into allowlist and merged into saved security.json on every load (preserved across restart/install); successful pair requests no longer count toward rate limit (repeated taps locked pairing out).
- Approve screen border glitch fixed: global box-sizing, margin/overflow-x reset, 100dvh, no outer border; waiting page polls /approve/status and reloads only when a request arrives (no 3s full-refresh flicker); pending page counts down in place.
- Install/master scripts pkill old node_server.py before tmux restart so stale server cannot keep serving 401s.

## v1.3.0 — Approval overhaul (no more hanging approval)
- Pending pairing persisted to disk (pending_pair.json, 600): survives node restart/watchdog bounce mid-approval.
- Approve page rebuilt static: never reloads, JS polls /approve/state and updates DOM in place — no flicker, pending request + huge APPROVE clearly shown, result inline.
- Approval window 2 -> 5 minutes; re-tapping Pair refreshes expiry; repeated taps never lock out.
- ADB fallback: verde-complete.sh detects pending request (token-auth /pair/pending) after the Samsung PAIR tap and auto-approves (/pair/approve-adb, Samsung allowlist + node token). Web approve no longer a single point of failure.
- Verde-local CLI fallback: scripts/approve-now.sh (APPROVE_NOW/DENY_NOW flag, consumed in ~1s).
- App: LAN-first, explicit timeouts everywhere, backoff status poll with visible countdown, handshake retry x3, clear errors — no silent hang.
- Master script: simulated pending -> ADB approve -> handshake -> revoke test proves approval path before real pairing; old node/watchdog killed reliably on restart.
- Samsung-only allowlist (LAN 192.168.4.28 + tailnet 100.68.211.98), intrusion alerts/audit, lockdown unchanged.

## v1.3.1 — Restart actually restarts (Samsung-only + intrusion, verified)
- ROOT CAUSE of "paired then nothing": master/install scripts typed `tmux kill...; pkill...; pkill...` via ADB `input text`; verde's /system/bin/sh split on the semicolons, so the kills ran (and failed) in sh with literal %s — never in Termux. Old server kept running: no /pair/pending (404), token mismatch, /status empty.
- Fix: ONE command per ADB typing, no semicolons ever (script asserts it); verde Termux brought foreground via monkey and focus verified via dumpsys before typing; never type into sh. Focus failure = fail loud with super-large manual fallback.
- Server /version endpoint (Samsung-only, unknown = 403 + intrusion event); version also in /health, /status, handshake challenge. Master polls /version after restart and FAILS LOUD if old server still answering.
- Token sync verified: authenticated /status 200 with Samsung env token; empty/401 triggers one automatic re-sync (push token+helper, restart, re-verify), then fail loud. Token never printed.
- Simulated pair test must PASS (pending -> ADB approve -> handshake -> revoke) or script fails loud — no more warn-and-continue. Missing openssl also fails loud.
- Samsung-only + intrusion verified every run: Samsung LAN+tailnet approve 200, unauth security/camera 401, TV (unknown) approve 403 AND intrusion event recorded; security events endpoint authenticated.

## v1.3.2 — Tailscale auto-fix (allowlist union, tailnet status must be 200)
- Allowlist merge is now UNION everywhere (server load/save/startup, verde helper): seeded Samsung LAN 192.168.4.28 + tailnet 100.68.211.98 + saved + detected + learned. Empty/stale saved security.json can never evict the Samsung; merged allowlist persisted on startup and every save; seeded IPs cannot be removed via allowlist admin.
- Master verde-complete.sh auto-fixes Tailscale: detects Samsung tailnet IP (opens Tailscale app if detection fails), verifies tailnet health + authenticated /status with retries (15s, was one 5s shot), on empty/403 auto re-seeds allowlist via ADB helper + focus-verified restart (no semicolon typing) + re-verifies, then opens Tailscale on Samsung+verde with Always-on guidance and retries. Still failing = fail loud named TAILSCALE STATUS FAILED with HTTP code/body.
- /status battery cached 60s / 3s timeout (termux-battery-status could block 10s > curl timeout = empty tailnet status).
- Samsung-only + intrusion preserved: unknown approve/version 403 + intrusion event, unauth security/camera 401.

## 1.6.0 — TV-USB charging + LAN integration
- Node battery normalized (source usb/ac/wireless, charging, usb_powered); power inference: TV USB likely / standby USB / AC / NOT charging.
- New authed `/lan` `/power` `/tv`: verde battery+power, BeyondTV5 online/cast/ADB, Samsung receiver/dashboard links, alert flags. `/status` carries `power`+`lan`.
- Power loop alerts (Samsung receiver): charging lost/restored, battery low <30 / critical <15, TV off + verde discharging (standby USB cut).
- Portal app + web GUI: TV POWER / CHARGING and TV / LAN cards.
- `scripts/tv-usb-charge-setup.sh`: one-command setup/verify + standby USB test. Software cannot force a dead TV USB port to supply power.

## v1.7.2 camera latency boost
- MJPEG stream in Portal (latest-frame only, no snapshot polling backlog), BOOST 640p/Q55/15fps, BALANCED 960p/Q70/10fps, QUALITY 720p/Q85/5fps toggle.
- VerdeCam frame-drop throttle, TCP_NODELAY, wake lock, urgent-display thread, AE/AF lock option, fps/latency/mode readout.
- Honest: no hardware overclock; thermal (>40C) and low-battery auto-throttle protects verde.
