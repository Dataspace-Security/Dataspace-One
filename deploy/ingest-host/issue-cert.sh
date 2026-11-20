#!/usr/bin/env bash
#
# Get, and keep renewing, a publicly trusted certificate for the agent listener.
#
#   ./issue-cert.sh <host> <contact-email>
#
# <host> is the name in DLP_AGENT_URL (e.g. oneagent.dataspacesecurity.com), which
# must already resolve to THIS machine with Cloudflare's proxy off, and port 80
# must be reachable from the internet for the check: Let's Encrypt's HTTP-01
# challenge, answered by certbot itself for the few seconds it takes. Nothing else
# listens on 80 here. (Behind a firewall that cannot open 80, use a DNS-01
# challenge instead and point the renewal hook below at it.)
#
# Needs certbot (apt install certbot, or snap install --classic certbot) and docker.
#
# It installs a renewal hook that copies the renewed pair into ./secrets and
# restarts the listener. Let's Encrypt certificates last 90 days; certbot renews
# at 60, from its own timer.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <host> <contact-email>" >&2
  exit 2
fi
host=$1
email=$2

if ! command -v certbot >/dev/null; then
  echo "certbot is not installed (apt install certbot, or snap install --classic certbot)" >&2
  exit 1
fi

# The device listener holds its own port (9443 by default), not 80, so the
# challenge can bind 80.
certbot certonly --standalone --non-interactive --agree-tos \
  -m "$email" -d "$host" \
  --deploy-hook "$(pwd)/renew-hook.sh $host"

# Run the hook once now, so the first start has the files in place.
RENEWED_LINEAGE="/etc/letsencrypt/live/$host" ./renew-hook.sh "$host"
echo "certificate for $host is in ./secrets; start with: docker compose up -d"
