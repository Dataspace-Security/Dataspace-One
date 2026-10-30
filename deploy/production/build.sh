#!/usr/bin/env bash
#
# Builds the dssone-server image for this compose file, the same way
# scripts/airgap-bundle.sh does for the private edition: the binary comes
# from scripts/build-release.sh (deterministic, reproducible -- see that
# script's own header) and this just packages it with deploy/Dockerfile.
# Building a second time inside a Dockerfile's own RUN step would produce a
# binary the published build log does not cover.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

tag="${TAG:-local}"

if ! command -v docker >/dev/null 2>&1; then
    echo "build.sh: docker is required" >&2
    exit 1
fi

echo "==> building the release binary"
GOOS=linux GOARCH=amd64 scripts/build-release.sh >/dev/null
binary="dist/dssone-server-linux-amd64"
if [ ! -f "$binary" ]; then
    echo "build.sh: expected $binary from build-release.sh" >&2
    exit 1
fi

echo "==> assembling the image context"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
cp "$binary" "$stage/dssone-server"
cp deploy/Dockerfile "$stage/Dockerfile"

if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    cp /etc/ssl/certs/ca-certificates.crt "$stage/ca-certificates.crt"
elif [ -f /etc/ssl/cert.pem ]; then
    cp /etc/ssl/cert.pem "$stage/ca-certificates.crt"
else
    echo "build.sh: no CA bundle found on this host" >&2
    exit 1
fi
cp "$(go env GOROOT)/lib/time/zoneinfo.zip" "$stage/zoneinfo.tar.gz"

echo "==> building the console"
( cd web/console && npm ci && npm run build )

echo "==> building the image"
docker build --quiet --tag "dataspace-dlp:${tag}" "$stage" >/dev/null

echo
echo "image: dataspace-dlp:${tag}"
echo "console: web/console/dist (mounted by docker-compose.yml, not baked in)"
echo
echo "Next: deploy/production/README.md"
