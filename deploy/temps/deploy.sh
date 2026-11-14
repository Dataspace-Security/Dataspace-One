#!/usr/bin/env bash
# Deploy one dssone image to Temps. Runs on the Temps control plane, as the
# forced command of the deploy key the GitHub workflow uses, so that key can do
# this and nothing else:
#
#   command="/home/deploy/dssone/deploy.sh",restrict ssh-ed25519 AAAA... dssone-deploy
#
# The image reference arrives as the SSH command (SSH_ORIGINAL_COMMAND); a
# short-lived registry token may arrive on stdin. Steps:
#
#   1. Pull both platforms of the image. Temps decides which nodes may run an
#      image from the platforms held locally on the control plane, and its own
#      pull fetches only amd64, so without this the arm64 node is excluded.
#   2. Run migrations once, as dlp_migrate, against the current postgres-main
#      primary (found through the hcb-pg-role agents on port 6268). The server's
#      own role has no DDL rights, so this must happen before the new image
#      starts serving.
#   3. Hand the image to Temps with deploy:image.
#
# Secrets (role passwords) come from ~/dssone/secrets.env (0600) and never
# leave this host.
set -euo pipefail

IMAGE_RE='^ghcr\.io/dataspace-security/dataspace-dlp/dssone:[A-Za-z0-9._-]{1,128}$'
SECRETS="${DSSONE_SECRETS:-$HOME/dssone/secrets.env}"
TEMPS_PROJECT="${DSSONE_TEMPS_PROJECT:-dataspace-one}"
TEMPS_ENVIRONMENT="${DSSONE_TEMPS_ENVIRONMENT:-production}"
# postgres-main members: mesh address, Postgres port. The role agent on each
# answers "up" only on the primary.
MEMBERS=("10.201.0.5:6261" "10.201.0.8:6263" "10.201.0.7:6262")

image="${SSH_ORIGINAL_COMMAND:-${1:-}}"
if ! [[ "$image" =~ $IMAGE_RE ]]; then
    echo "deploy.sh: refusing image reference '$image'" >&2
    exit 2
fi

# Optional registry token on stdin, used from a throwaway Docker config so the
# control plane's own ghcr.io login (other apps deploy with it) is untouched.
docker_cfg=""
if [ ! -t 0 ]; then
    token="$(head -c 4096 || true)"
    if [ -n "$token" ]; then
        docker_cfg="$(mktemp -d)"
        trap 'rm -rf "$docker_cfg"' EXIT
        printf '%s' "$token" | DOCKER_CONFIG="$docker_cfg" docker login ghcr.io -u dssone-deploy --password-stdin >/dev/null
    fi
fi
pull() {
    if [ -n "$docker_cfg" ]; then DOCKER_CONFIG="$docker_cfg" docker pull -q "$@"; else docker pull -q "$@"; fi
}

echo "==> pulling $image (arm64 and amd64)"
for platform in linux/arm64 linux/amd64; do
    for attempt in 1 2 3; do
        pull --platform "$platform" "$image" >/dev/null && break
        if [ "$attempt" = 3 ]; then
            echo "::error::could not pull $platform of $image" >&2
            exit 1
        fi
        sleep 10
    done
done

echo "==> finding the postgres-main primary"
primary=""
for member in "${MEMBERS[@]}"; do
    ip="${member%:*}"
    answer="$(timeout 3 bash -c "cat < /dev/tcp/$ip/6268" 2>/dev/null | tr -d '\r\n' || true)"
    if [ "$answer" = "up" ]; then
        primary="$member"
        break
    fi
done
if [ -z "$primary" ]; then
    echo "::error::no postgres-main member reports itself primary; not migrating or deploying" >&2
    exit 1
fi
echo "primary: $primary"

echo "==> running migrations"
# shellcheck disable=SC1090
set -a; . "$SECRETS"; set +a
docker run --rm --network temps-app-network \
    -e DLP_MIGRATE_DATABASE_URL="postgres://dlp_migrate:${DLP_MIGRATE_PASSWORD}@${primary%:*}:${primary#*:}/dlp?sslmode=require" \
    "$image" -migrate

echo "==> deploying to Temps ($TEMPS_PROJECT/$TEMPS_ENVIRONMENT)"
npx -y @temps-sdk/cli --target-context temps-local deploy:image \
    --image "$image" \
    -p "$TEMPS_PROJECT" \
    -e "$TEMPS_ENVIRONMENT" \
    -y --timeout 600
