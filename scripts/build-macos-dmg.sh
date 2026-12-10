#!/usr/bin/env bash
# Build the agent's macOS disk image (.dmg) and a .zip of the same .pkg.
#
# Needs a Mac: hdiutil and the .pkg from scripts/build-macos-pkg.sh. It has
# never been run here. There is no Mac in this tree's CI.
#
#   make release && VERSION=0.1.0 scripts/build-macos-pkg.sh && scripts/build-macos-dmg.sh
#
# The image holds DataspaceOneAgent-<version>.pkg so a person can open the
# disk image and run the package. The zip is the same package, for the
# installer list that accepts .zip as well as .dmg.
#
# Environment:
#   VERSION   x.y.z (default 0.0.0); must match the .pkg name
#   OUT       default dist/pkg
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.0.0}"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "build-macos-dmg: VERSION must be x.y.z, got '$VERSION'" >&2
    exit 1
fi
OUT="${OUT:-dist/pkg}"
pkg="$OUT/DataspaceOneAgent-$VERSION.pkg"
dmg="$OUT/DataspaceOneAgent-$VERSION.dmg"
zipf="$OUT/DataspaceOneAgent-$VERSION.zip"

if [[ "$(uname -s)" != Darwin ]] || ! command -v hdiutil >/dev/null 2>&1; then
    echo "build-macos-dmg: needs macOS (hdiutil)" >&2
    exit 1
fi
if [[ ! -f "$pkg" ]]; then
    echo "build-macos-dmg: missing $pkg; run scripts/build-macos-pkg.sh first" >&2
    exit 1
fi

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$pkg" "$stage/"

rm -f "$dmg"
hdiutil create -volname "Dataspace ONE Agent $VERSION" -srcfolder "$stage" -ov -format UDZO "$dmg"

rm -f "$zipf"
(
    cd "$stage"
    zip -q -X "$OLDPWD/$zipf" "DataspaceOneAgent-$VERSION.pkg"
)

echo "build-macos-dmg: wrote $dmg"
echo "build-macos-dmg: wrote $zipf"
