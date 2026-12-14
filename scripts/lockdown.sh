#!/data/data/com.termux/files/usr/bin/bash
# Run from the Samsung (only allowed controller) after LOCKDOWN in Verde Portal.
# Disables ADB-over-TCP on verde + TV so no other device can shell them.
set -u
VERDE=192.168.4.26; TV=192.168.4.23
echo "== Verde ADB tcpip OFF =="
adb connect $VERDE:5555 >/dev/null 2>&1
adb -s $VERDE:5555 shell setprop service.adb.tcp.port -1
adb -s $VERDE:5555 shell stop adbd; sleep 1; adb -s $VERDE:5555 shell start adbd 2>/dev/null
echo "Verde ADB now USB/wireless-pairing only. Re-enable later: Developer options > Wireless debugging."
echo "== TV ADB tcpip OFF =="
adb connect $TV:5555 >/dev/null 2>&1
adb -s $TV:5555 shell setprop service.adb.tcp.port -1
adb -s $TV:5555 shell stop adbd; sleep 1; adb -s $TV:5555 shell start adbd 2>/dev/null
echo "TV ADB closed. Re-enable on TV: Settings > Developer options > USB debugging (only while Samsung controls it)."
echo "== Rotate node token (manual, secrets stay local) =="
echo "1) Verde Termux: edit ~/.node.env NODE_TOKEN to a new random value, restart node tmux oldnode"
echo "2) Samsung Termux: same value in ~/.oldphone-node.env (600), re-pair Verde Portal QR"
echo "Done. Portal lockdown stays until lifted in app (paired Samsung only)."
