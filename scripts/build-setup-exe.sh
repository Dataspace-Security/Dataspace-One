#!/usr/bin/env bash
# Build DSSOneSetup-x64.exe: the Windows installer people download and
# double-click (cmd/dssone-setup). It embeds the agent MSI, so build that
# first (scripts/build-msi.sh). The server stamps each download with the
# workspace's enrolment code (internal/installtag); sign this file before it
# is published, since stamping keeps an Authenticode signature valid.
#
#   VERSION=0.1.0 scripts/build-msi.sh && VERSION=0.1.0 scripts/build-setup-exe.sh
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.0.0}"
MSI="${MSI:-dist/msi/DataspaceOneAgent.msi}"
OUT="${OUT:-dist}"
if [[ ! -f "$MSI" ]]; then
    echo "build-setup-exe: missing $MSI; run scripts/build-msi.sh first" >&2
    exit 1
fi
payload=cmd/dssone-setup/payload/DataspaceOneAgent.msi
cp "$MSI" "$payload"
trap 'rm -f "$payload"; scripts/winres.sh --clean dssone-setup' EXIT
# Version information, the manifest (which asks for administrator rights) and
# the icon: an unsigned installer with none of them is what antivirus
# heuristics flag.
scripts/winres.sh dssone-setup "$VERSION"
mkdir -p "$OUT"
# -s -w stay: no vendor documents a stripped Go binary as a detection reason,
# and the release builds strip every binary the same way (build-release.sh).
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -H windowsgui -X main.version=$VERSION" \
    -o "$OUT/DSSOneSetup-x64.exe" ./cmd/dssone-setup
echo "build-setup-exe: wrote $OUT/DSSOneSetup-x64.exe (unsigned; sign it before publishing: scripts/sign-windows.sh)"
