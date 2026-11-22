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
#   3. Move the agent listener on this host (deploy/ingest-host, in
#      ~/ingest-host) to the same image: it shares the console's database and
#      CA key, so it must run the same version. Before the console, so that a
#      release whose listener does not come up stops here, with the listener
#      put back on the image it ran before and the console never switched:
#      both stay on one version. (The other order left the console on the new
#      release and the listener on the old one.) Skipped when there is no
#      listener here.
#   4. Hand the image to Temps with deploy:image.
#
# This file is installed by hand as ~/dssone/deploy.sh (it is the deploy key's
# forced command, so CI must not be able to change it), and the listener runs
# from a hand-installed compose file. The image carries the repository's copy
# of both under /deploy; step 1 compares them and warns when either has fallen
# behind, since otherwise a change to them in the repository never takes
# effect and nothing says so.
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

# Are this script and the listener's compose file the ones this release was
# built with? Warn only: this script is the deploy key's forced command, and
# installing a newer copy of itself from an image CI pushed would let CI
# change what that key may do.
check_copy() { # <path in image> <installed copy> <what>
    local got="$drift_dir/$(basename "$1")"
    docker cp -q "$drift_cid:$1" "$got" 2>/dev/null || return 0 # an older image carries none
    [ -f "$2" ] || return 0
    if ! cmp -s "$got" "$2"; then
        echo "::warning::$3 ($2) differs from the one in this release; install the repository's copy, or the change never takes effect" >&2
    fi
}
if drift_cid="$(docker create "$image" 2>/dev/null)"; then
    drift_dir="$(mktemp -d)"
    check_copy /deploy/deploy.sh "$(readlink -f "${BASH_SOURCE[0]}")" "the control plane's deploy.sh"
    check_copy /deploy/ingest-compose.yml "${DSSONE_INGEST_DIR:-$HOME/ingest-host}/docker-compose.yml" "the agent listener's docker-compose.yml"
    docker rm -f "$drift_cid" >/dev/null 2>&1 || true
    rm -rf "$drift_dir"
fi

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

# --- the agent listener ------------------------------------------------------
INGEST_DIR="${DSSONE_INGEST_DIR:-$HOME/ingest-host}"
INGEST_ENV="$INGEST_DIR/.env"

# Point .env at an image, keeping the file's mode (it holds passwords).
set_listener_image() {
    local tmp
    tmp="$(mktemp "$INGEST_DIR/.env.XXXXXX")"
    chmod --reference="$INGEST_ENV" "$tmp"
    grep -v '^DSSONE_IMAGE=' "$INGEST_ENV" >"$tmp" || true
    printf "DSSONE_IMAGE='%s'\n" "$1" >>"$tmp"
    mv "$tmp" "$INGEST_ENV"
}

# Start the listener from .env and wait for its healthcheck.
start_listener() {
    (cd "$INGEST_DIR" && docker compose up -d --pull never --wait --wait-timeout 180 ingest)
}

if [ -f "$INGEST_ENV" ] && [ -f "$INGEST_DIR/docker-compose.yml" ]; then
    previous="$(sed -n "s/^DSSONE_IMAGE=['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}\$/\1/p" "$INGEST_ENV" | tail -1)"
    echo "==> moving the agent listener to $image (was ${previous:-unset})"
    set_listener_image "$image"
    if start_listener; then
        echo "agent listener healthy on $image"
    else
        echo "::error::the agent listener did not become healthy on $image; the console is NOT being deployed, so both stay on the previous release" >&2
        # Internet scanners fill the log with TLS handshake errors; skip them.
        (cd "$INGEST_DIR" && docker compose logs --no-color --tail 300 ingest) 2>&1 \
            | grep -vE 'TLS handshake error|postgres(ql)?://|password' | tail -30 >&2 || true
        if [ -n "$previous" ] && [ "$previous" != "$image" ]; then
            echo "==> putting the agent listener back on $previous" >&2
            set_listener_image "$previous"
            start_listener || echo "::error::the agent listener is not healthy on $previous either" >&2
        fi
        exit 1
    fi
else
    echo "==> no agent listener in $INGEST_DIR; skipping it"
fi

echo "==> deploying to Temps ($TEMPS_PROJECT/$TEMPS_ENVIRONMENT)"
npx -y @temps-sdk/cli --target-context temps-local deploy:image \
    --image "$image" \
    -p "$TEMPS_PROJECT" \
    -e "$TEMPS_ENVIRONMENT" \
    -y --timeout 600
