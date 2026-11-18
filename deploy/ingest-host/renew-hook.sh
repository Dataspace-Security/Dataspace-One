#!/usr/bin/env bash
#
# certbot's deploy hook, and issue-cert.sh's last step: put the current
# certificate and key where the compose file's secrets expect them, then restart
# the listener so it presents the new one. Run by certbot after each renewal;
# not meant to be run by hand.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

host=${1:?usage: renew-hook.sh <host>}
live=${RENEWED_LINEAGE:-/etc/letsencrypt/live/$host}

mkdir -p secrets
# The container runs as uid 65532 (see deploy/temps/Dockerfile), so the pair
# must be readable by that user and by nobody else.
install -m 0644 -o 0 -g 0 "$live/fullchain.pem" secrets/agent_cert.pem
install -m 0640 -o 0 -g 65532 "$live/privkey.pem" secrets/agent_key.pem

# Restart only if it is already running: the first call, before the stack has
# ever been started, must not fail for lack of a container.
if docker compose ps --status running --services 2>/dev/null | grep -qx ingest; then
  docker compose restart ingest
fi
