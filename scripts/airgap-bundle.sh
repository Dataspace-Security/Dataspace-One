#!/usr/bin/env bash
#
# Build the offline install bundle for the private edition.
#
# The output is one tarball that can be carried across an air gap on removable
# media and installed on a host with no route to anything: images, manifests,
# the schema bootstrap, and a checksum file covering all of it.
#
# # Why the images are saved rather than pulled
#
# On the target network there is no registry. `docker load` from a tarball is
# the only way an image gets onto that host, and a manifest that names a tag
# would have nothing to resolve it against -- so compose.yml pins digests and
# sets pull_policy: never, and this script is what makes those digests true.
#
# # Why the binary is built by build-release.sh and not here
#
# That script already produces a deterministic binary and verify-reproducible.sh
# already proves it. Building again inside this one would produce a second
# artefact the published checksums do not cover, and a customer comparing what
# they were shipped against what we said we shipped would have nothing to
# compare.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

version="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)}"
out="${OUT:-dist/airgap}"
image="${IMAGE:-ghcr.io/dataspace-security/dssone-server}"
postgres_image="${POSTGRES_IMAGE:-postgres:16.4-alpine}"

if ! command -v docker >/dev/null 2>&1; then
    echo "airgap-bundle: docker is required to save images" >&2
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    echo "airgap-bundle: the docker daemon is not reachable" >&2
    exit 1
fi

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

echo "==> building the release binary"
# Linux only: the private edition is installed on a Linux host, and cross-
# compiling here rather than inside a container keeps the one deterministic
# build path this repository has.
GOOS=linux GOARCH=amd64 scripts/build-release.sh >/dev/null
binary="dist/dssone-server-linux-amd64"
if [ ! -f "$binary" ]; then
    echo "airgap-bundle: expected $binary from build-release.sh" >&2
    exit 1
fi

echo "==> assembling the image context"
ctx="$stage/ctx"
mkdir -p "$ctx"
cp "$binary" "$ctx/dssone-server"
cp deploy/Dockerfile "$ctx/Dockerfile"

# Certificates and zone data, copied from the build host rather than installed
# in the image. The image has no package manager and this script may itself be
# running somewhere without a network.
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    cp /etc/ssl/certs/ca-certificates.crt "$ctx/ca-certificates.crt"
elif [ -f /etc/ssl/cert.pem ]; then
    cp /etc/ssl/cert.pem "$ctx/ca-certificates.crt"
else
    echo "airgap-bundle: no CA bundle found on this host" >&2
    exit 1
fi
# Go's time package reads a zip, and $GOROOT ships exactly the one we want, so
# the zone data in the image is the zone data the binary was built against.
cp "$(go env GOROOT)/lib/time/zoneinfo.zip" "$ctx/zoneinfo.tar.gz"

echo "==> building the image"
docker build --quiet --tag "${image}:${version}" "$ctx" >/dev/null

# The digest is what the manifest pins, so it is read back from the image that
# was just built rather than assumed.
digest="$(docker image inspect --format '{{index .Id}}' "${image}:${version}")"

echo "==> saving images"
mkdir -p "$out"
docker save "${image}:${version}" "$postgres_image" | gzip -9 > "$stage/images.tar.gz"

echo "==> assembling the bundle"
bundle="$stage/dataspace-dlp-${version}"
mkdir -p "$bundle/secrets"
cp "$stage/images.tar.gz" "$bundle/"
cp deploy/airgap/compose.yml "$bundle/compose.yml"
cp deploy/airgap/.env.example "$bundle/.env.example"
cp deploy/bootstrap.sql "$bundle/bootstrap.sql"
# `cp` alone does not guarantee the executable bit survives umask, and
# compose.yml's postgres service depends on Postgres's own init-script
# scanner seeing this one as executable to run it directly rather than
# merely sourcing it inertly.
cp deploy/bootstrap.sh "$bundle/bootstrap.sh"
chmod +x "$bundle/bootstrap.sh"
cp deploy/airgap/INSTALL.md "$bundle/INSTALL.md"

# The digests the manifest must carry, written beside it rather than edited into
# it by this script: a manifest rewritten at bundle time is a manifest nobody
# reviewed. Installation compares the two.
cat > "$bundle/IMAGES.txt" <<EOF
${image}:${version} ${digest}
${postgres_image}
EOF

# Secrets are the operator's to create. The directory is shipped empty with a
# note, because a bundle containing a key is a bundle that must be handled like
# a key, and this one travels on a USB stick.
cat > "$bundle/secrets/README" <<'EOF'
Put these here before starting the stack. None of them ships in the bundle.

  ca_kek            base64 of 32 random bytes: openssl rand -base64 32
                    THE most important file in the deployment. Everything sealed
                    at rest is unreadable without it, and it must not be backed
                    up beside the database dump.
  license           the signed licence file from your vendor contact
  postgres_password a strong password; also set it in .env
  agent_cert.pem    the TLS certificate the fleet connects to
  agent_key.pem     its private key
EOF

echo "==> writing checksums"
( cd "$bundle" && find . -type f ! -name SHA256SUMS -print0 | sort -z |
    xargs -0 shasum -a 256 > SHA256SUMS )

tar -C "$stage" -czf "${out}/dataspace-dlp-${version}-airgap.tar.gz" "dataspace-dlp-${version}"
shasum -a 256 "${out}/dataspace-dlp-${version}-airgap.tar.gz" \
    > "${out}/dataspace-dlp-${version}-airgap.tar.gz.sha256"

echo
echo "bundle:  ${out}/dataspace-dlp-${version}-airgap.tar.gz"
echo "image:   ${image}:${version}"
echo "digest:  ${digest}"
echo
echo "Pin that digest in deploy/airgap/compose.yml before shipping, and commit"
echo "the change: the manifest in the bundle must be one a human has reviewed."
