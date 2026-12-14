# Changelog
## 1.0
- Verde Portal Compose app: tailnet-first auto-discovery, live camera, VPN/network/battery/Wi-Fi/motion/uptime cards, events/login audit, Tailscale deep link, reconnect, copy portal URL, revoke.
- Mutual handshake: RSA Keystore device key, verde server fingerprint pinning, paired-device registry, nonce challenge-response, session issue, revocation.
- One-time QR/deep-link pairing from local env token; token Keystore-encrypted, never embedded.
- Server: /handshake/challenge, /handshake, /handshake/revoke, /handshake/devices added; existing portal/endpoints preserved.
- Exact SecMon 4-part ship.sh, stable committed keystore, updates in place.
