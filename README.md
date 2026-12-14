# Verde Portal

High-end portal app for the verde old-phone node (camera + Wi-Fi signals + server).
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
