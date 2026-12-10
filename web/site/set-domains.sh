#!/usr/bin/env bash
# Set the public address the site is served from. It is used for canonical
# URLs, the sitemap and the share tags; links to the console are relative
# (/login, /signup) because both live on one address.
# Usage: ./set-domains.sh https://your-domain
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 https://your-domain" >&2; exit 1; }
site="${1%/}"
cd "$(dirname "$0")"
grep -rlE "https://one\.dataspacesecurity\.com" --include='*.html' --include='*.xml' --include='*.txt' . | while read -r f; do
  sed -i "s#https://one\.dataspacesecurity\.com#${site}#g" "$f"
done
echo "site: ${site}"
