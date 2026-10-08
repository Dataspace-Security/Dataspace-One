#!/usr/bin/env bash
# Bring up the local stack so real agents can enrol.
#
# The e2e seed stores a placeholder bundle-signing key (its smoke test runs
# without a KEK), which an agent cannot pin. This script retires that key and
# publishes a bundle, which makes the server mint a real one. It seeds only on
# an empty database: re-running the seed wipes every table, including the
# enrollment tokens you have just minted.
#
#   deploy/local-up.sh          # start (seeds on first run only)
#   deploy/local-up.sh reset    # wipe the database and start over
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

C="docker compose -f deploy/docker-compose.local.yml"
TOKEN="${DLP_DEV_TOKEN:-local-dev-token-0123456789}"
BASE="http://127.0.0.1:18080"
PSQL="docker exec deploy-postgres-1 psql -U postgres -d dlp_local -Atq"

if [ ! -s deploy/local-secrets/ca_kek ]; then
  mkdir -p deploy/local-secrets
  openssl rand -base64 32 > deploy/local-secrets/ca_kek
  MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout deploy/local-secrets/agent-key.pem -out deploy/local-secrets/agent.pem \
    -subj "/CN=server" -addext "subjectAltName=DNS:server,DNS:localhost,IP:127.0.0.1" 2>/dev/null
fi

[ "${1:-}" = reset ] && $C down -v

$C up -d postgres
until [ "$($PSQL -c 'select 1' 2>/dev/null)" = 1 ]; do sleep 2; done

seeded=$($PSQL -c "select to_regclass('public.tenants') is not null and exists(select 1 from tenants)" 2>/dev/null || echo f)
if [ "$seeded" != t ]; then
  $C run --rm --no-deps seed
fi
$C up -d --no-deps server
until curl -fsS "$BASE/readyz" >/dev/null 2>&1; do sleep 3; done

# Replace the placeholder key only if one is still the active key.
if [ "$($PSQL -c "select count(*) from tenant_signing_keys where retired_at is null and octet_length(public_key) <> 32")" != 0 ]; then
  $PSQL -c "update tenant_signing_keys set retired_at = now() where octet_length(public_key) <> 32"
  curl -fsS -X POST "$BASE/api/v1/bundles/publish" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' -d '{}' >/dev/null
  echo "replaced the placeholder signing key and published a bundle"
fi
echo "ready: $BASE  (token: $TOKEN)"
