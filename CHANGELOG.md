# Changelog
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
