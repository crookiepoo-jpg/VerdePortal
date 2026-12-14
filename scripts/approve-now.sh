#!/data/data/com.termux/files/usr/bin/bash
# Verde-local CLI approve fallback. Run ON VERDE in Termux:
#   bash ~/oldphone-node/approve-now.sh          # approve pending pairing
#   bash ~/oldphone-node/approve-now.sh deny     # deny pending pairing
# Server watches the flag file every 1s and consumes it. No web page needed.
set -u
mkdir -p "$HOME/oldphone-node"
if [ "${1:-approve}" = deny ]; then
  touch "$HOME/oldphone-node/DENY_NOW"; echo "DENY flag set - verde node applies it within ~1s"
else
  touch "$HOME/oldphone-node/APPROVE_NOW"; echo "APPROVE flag set - verde node applies it within ~1s"
fi
