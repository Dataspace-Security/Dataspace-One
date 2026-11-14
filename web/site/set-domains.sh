#!/usr/bin/env bash
# Point the site at its real domains. Usage: ./set-domains.sh <site-url> <console-url>
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 https://site-domain https://console-domain" >&2; exit 1; }
site="${1%/}"; app="${2%/}"
cd "$(dirname "$0")"
# The console URL contains the site URL, so replace it first.
grep -rlE "one\.dataspacesecurity\.com" --include='*.html' --include='*.xml' --include='*.txt' . | while read -r f; do
  sed -i "s#https://app\.one\.dataspacesecurity\.com#${app}#g; s#https://one\.dataspacesecurity\.com#${site}#g" "$f"
done
echo "site: ${site}   console: ${app}"
