#!/usr/bin/env bash
#
# Get, and keep renewing, a publicly trusted certificate for the agent listener.
#
#   ./issue-cert.sh <host> <contact-email>
#
# <host> is the name in DLP_AGENT_URL (e.g. oneagent.dataspacesecurity.com). The
# check is Let's Encrypt's DNS-01 challenge, answered through Cloudflare's API:
# certbot adds a short-lived TXT record to the zone and Let's Encrypt reads it.
# Nothing on this machine has to be reachable from the internet for it, so no
# port 80 or 443 is used or opened; only the listener's own port (9443) is.
#
# Before running it:
#
#   1. Install certbot and its Cloudflare plugin:
#        apt install certbot python3-certbot-dns-cloudflare
#      or: snap install --classic certbot && snap set certbot trust-plugin-with-root=ok \
#          && snap install certbot-dns-cloudflare
#   2. In the Cloudflare dashboard make an API token (My Profile > API Tokens) with
#      the one permission "Zone > DNS > Edit", limited to this zone. It is a
#      credential: you create it and put it in the file yourself.
#   3. Save it as ./secrets/cloudflare.ini, readable by root only:
#        dns_cloudflare_api_token = <the token>
#        chmod 600 secrets/cloudflare.ini
#
# <host> must still resolve to THIS machine with Cloudflare's proxy off (DNS
# only): the challenge proves the name is yours, not where it points.
#
# It installs a renewal hook that copies the renewed pair into ./secrets and
# restarts the listener. Let's Encrypt certificates last 90 days; certbot renews
# at 60, from its own timer, using the same token.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <host> <contact-email>" >&2
  exit 2
fi
host=$1
email=$2

if ! command -v certbot >/dev/null; then
  echo "certbot is not installed (apt install certbot python3-certbot-dns-cloudflare)" >&2
  exit 1
fi

creds="$(pwd)/secrets/cloudflare.ini"
if [ ! -f "$creds" ]; then
  echo "no $creds: put the Cloudflare API token there as" >&2
  echo "  dns_cloudflare_api_token = <token>   (Zone > DNS > Edit, this zone only)" >&2
  echo "and chmod 600 it" >&2
  exit 1
fi
# A token anyone on the host can read is a token anyone on the host can use to
# rewrite this zone's DNS. certbot warns about it; refuse instead.
mode=$(stat -c '%a' "$creds")
if [ "${mode: -2}" != "00" ]; then
  echo "$creds is mode $mode; make it readable by its owner only: chmod 600 $creds" >&2
  exit 1
fi

certbot certonly --non-interactive --agree-tos \
  --dns-cloudflare --dns-cloudflare-credentials "$creds" \
  --dns-cloudflare-propagation-seconds 30 \
  -m "$email" -d "$host" \
  --deploy-hook "$(pwd)/renew-hook.sh $host"

# Run the hook once now, so the first start has the files in place.
RENEWED_LINEAGE="/etc/letsencrypt/live/$host" ./renew-hook.sh "$host"
echo "certificate for $host is in ./secrets; start with: docker compose up -d"
