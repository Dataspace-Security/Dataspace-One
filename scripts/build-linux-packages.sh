#!/usr/bin/env bash
# Build the agent's Linux packages (.deb and .rpm) with nfpm.
#
# The packages carry the binaries `make release` produced rather than building
# their own, for the same reason the MSI does (scripts/build-msi.sh): what
# ships is what was verified reproducible.
#
#   make release && VERSION=0.1.0 scripts/build-linux-packages.sh
#
# Environment:
#   VERSION   x.y.z (default 0.0.0). deb and rpm both order by it, so it must
#             rise with every build for an upgrade to replace the last one.
#   ARCHS     default "amd64 arm64"
#   OUT       default dist/pkg
#   NFPM      an nfpm binary to use; without one, the pinned container image
#             is run with docker.
#
# Not signed. Neither the packages nor a repository are signed yet: install
# them with `apt install ./file.deb` or `dnf install ./file.rpm`, or publish
# them through your own signed internal repository. See docs/deploy/linux.md.
#
# What has been run: this script under docker with nfpm v2.49.0, and the
# resulting packages installed and removed in ubuntu 22.04/24.04, debian 12 and
# rocky 9 containers by scripts/test-linux-package.sh (.github/workflows/
# install-matrix.yml). Not installed on a machine with systemd as PID 1 against
# a real control plane.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.0.0}"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "build-linux-packages: VERSION must be x.y.z, got '$VERSION'" >&2
    exit 1
fi
ARCHS="${ARCHS:-amd64 arm64}"
OUT="${OUT:-dist/pkg}"
NFPM_IMAGE="goreleaser/nfpm:v2.49.0"

for arch in $ARCHS; do
    for bin in dssone-agent dssone-browser-host dssone-remote-helper; do
        if [[ ! -f "dist/$bin-linux-$arch" ]]; then
            echo "build-linux-packages: missing dist/$bin-linux-$arch; run 'make release' first" >&2
            exit 1
        fi
    done
done

run_nfpm() {
    if [[ -n "${NFPM:-}" ]]; then
        "$NFPM" "$@"
    elif command -v nfpm >/dev/null 2>&1; then
        nfpm "$@"
    elif command -v docker >/dev/null 2>&1; then
        # As the invoking user, so the packages are not left owned by root.
        docker run --rm --user "$(id -u):$(id -g)" \
            -e VERSION -e ARCH \
            -v "$PWD:/src" -w /src "$NFPM_IMAGE" "$@"
    else
        echo "build-linux-packages: needs nfpm (https://nfpm.goreleaser.com) or docker" >&2
        exit 1
    fi
}

# nfpm expands the environment in version and arch but not in a file's
# source path, so each architecture's binary is staged at the one path the
# config names.
stage=dist/pkg-stage
mkdir -p "$OUT" "$stage"
trap 'rm -rf "$stage"' EXIT
# The AppStream metadata App Center and GNOME Software show, with this
# version and the build date filled in. SOURCE_DATE_EPOCH, when set, keeps a
# rebuild of the same source byte-identical.
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    build_date=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%d 2>/dev/null || date -u -r "$SOURCE_DATE_EPOCH" +%Y-%m-%d)
else
    build_date=$(date -u +%Y-%m-%d)
fi
sed -e "s/@VERSION@/$VERSION/" -e "s/@DATE@/$build_date/" \
    deploy/linux/one.dataspacesecurity.agent.metainfo.xml >"$stage/one.dataspacesecurity.agent.metainfo.xml"
if command -v appstreamcli >/dev/null 2>&1; then
    appstreamcli validate --no-net "$stage/one.dataspacesecurity.agent.metainfo.xml" >/dev/null || {
        echo "build-linux-packages: the AppStream metadata does not validate (appstreamcli validate)" >&2
        exit 1
    }
fi
for arch in $ARCHS; do
    cp "dist/dssone-agent-linux-$arch" "$stage/dssone-agent"
    cp "dist/dssone-browser-host-linux-$arch" "$stage/dssone-browser-host"
    cp "dist/dssone-remote-helper-linux-$arch" "$stage/dssone-remote-helper"
    for packager in deb rpm; do
        VERSION="$VERSION" ARCH="$arch" \
            run_nfpm package --config deploy/linux/nfpm.yaml --packager "$packager" --target "$OUT/"
    done
done

echo "build-linux-packages: wrote"
ls -1 "$OUT"/dssone-agent*"$VERSION"* | sed 's/^/  /'
echo "build-linux-packages: NOT SIGNED."
