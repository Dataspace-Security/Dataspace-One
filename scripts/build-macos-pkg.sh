#!/usr/bin/env bash
# Build the agent's macOS installer package (.pkg). Unsigned until signed (below).
#
# Needs a Mac: pkgbuild and lipo ship with the Xcode command line tools and
# exist nowhere else. It has never been run. There is no Mac here.
#
#   make release && VERSION=0.1.0 scripts/build-macos-pkg.sh
#
# What the package does:
#   payload   /usr/local/bin/dssone-agent, a universal (arm64 + x86_64) binary
#             made with lipo from the two release builds. The same path the
#             one-line installer uses, so the two routes upgrade each other,
#             and the path the PPPC profile in deploy/macos/profiles names.
#   preinstall   deploy/macos/scripts/preinstall: unregisters a running agent
#                (identity kept) so the binary can be replaced.
#   postinstall  deploy/unix/postinstall.sh, shared with the deb and rpm:
#                re-registers an enrolled agent, or enrols from
#                /etc/dssone/agent.env (TOKEN, SERVER, PROXY), or says how.
#
# Unsigned means: Gatekeeper refuses it when a person double-clicks a
# downloaded copy, Intune's macOS LOB app type will not take it, and Jamf will
# not use it as a PreStage enrollment package. A Jamf policy is expected to
# install it (installer(8) on a file Jamf downloaded itself, with no quarantine
# attribute), but that has not been tried. Signing needs a "Developer ID Installer" certificate (productsign)
# and notarisation (notarytool); the Apple Developer ID is still being
# procured. The binary inside carries only the ad-hoc signature Go's linker
# gives darwin/arm64 builds, which is also why the PPPC profile's code
# requirement is a placeholder. See docs/deploy/jamf.md.
#
# Signing (scripts/sign-macos-pkg.sh, docs/deploy/installer-signing.md): when
# CODESIGN_IDENTITY names a Developer ID Application identity in the keychain
# (scripts/macos-keychain.sh imports it from CI secrets), both universal
# binaries are signed with it, with the hardened runtime and a timestamp,
# before they go into the payload -- notarization refuses unsigned code. The
# package itself is signed afterwards by sign-macos-pkg.sh. Without it the
# package is built exactly as before, unsigned.
#
# Environment:
#   VERSION            x.y.z (default 0.0.0); installer and MDM compare it on upgrade
#   OUT                default dist/pkg
#   CODESIGN_IDENTITY  optional; see above
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.0.0}"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "build-macos-pkg: VERSION must be x.y.z, got '$VERSION'" >&2
    exit 1
fi
OUT="${OUT:-dist/pkg}"
IDENTIFIER="com.dataspace.dlp.agent.pkg"

if [[ "$(uname -s)" != Darwin ]] || ! command -v pkgbuild >/dev/null 2>&1; then
    echo "build-macos-pkg: needs macOS with the Xcode command line tools (pkgbuild, lipo)" >&2
    exit 1
fi
for arch in arm64 amd64; do
    for bin in dssone-agent dssone-browser-host; do
        if [[ ! -f "dist/$bin-darwin-$arch" ]]; then
            echo "build-macos-pkg: missing dist/$bin-darwin-$arch; run 'make release' first" >&2
            exit 1
        fi
    done
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/root/usr/local/bin" "$work/scripts" "$OUT"
lipo -create -output "$work/root/usr/local/bin/dssone-agent" \
    dist/dssone-agent-darwin-arm64 dist/dssone-agent-darwin-amd64
chmod 0755 "$work/root/usr/local/bin/dssone-agent"
# The browser extension's native host, beside the agent, where `install`
# registers it with Chrome, Edge and Chromium.
lipo -create -output "$work/root/usr/local/bin/dssone-browser-host" \
    dist/dssone-browser-host-darwin-arm64 dist/dssone-browser-host-darwin-amd64
chmod 0755 "$work/root/usr/local/bin/dssone-browser-host"
lipo -info "$work/root/usr/local/bin/dssone-agent"

if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
    for bin in dssone-agent dssone-browser-host; do
        codesign --force --options runtime --timestamp \
            --identifier "com.dataspace.dlp.$bin" \
            --sign "$CODESIGN_IDENTITY" "$work/root/usr/local/bin/$bin"
        codesign --verify --strict --verbose=2 "$work/root/usr/local/bin/$bin"
    done
    echo "build-macos-pkg: binaries signed by $CODESIGN_IDENTITY"
fi

# The signed Endpoint Security host app, when this build has one
# (deploy/shims/macos, Developer ID-signed with the ES entitlement and
# notarized): dist/macos/DSS ONE Shim.app. The postinstall asks macOS to
# activate its system extension. Without it the Mac monitors only.
if [[ -d "dist/macos/DSS ONE Shim.app" ]]; then
    mkdir -p "$work/root/Applications"
    cp -R "dist/macos/DSS ONE Shim.app" "$work/root/Applications/"
    echo "build-macos-pkg: including the enforcement extension"
fi

# The session helper's LaunchAgent: started in every person's session at
# sign-in, where the clipboard is (ADR 0021).
mkdir -p "$work/root/Library/LaunchAgents"
install -m 0644 deploy/macos/launchagents/com.dataspace.dssone.session.plist \
    "$work/root/Library/LaunchAgents/com.dataspace.dssone.session.plist"

# installer(8) runs scripts named exactly preinstall and postinstall.
install -m 0755 deploy/macos/scripts/preinstall "$work/scripts/preinstall"
install -m 0755 deploy/unix/postinstall.sh "$work/scripts/postinstall"

pkg="$OUT/DataspaceOneAgent-$VERSION.pkg"
pkgbuild \
    --root "$work/root" \
    --scripts "$work/scripts" \
    --identifier "$IDENTIFIER" \
    --version "$VERSION" \
    --install-location / \
    --ownership recommended \
    "$pkg"

# Check what was built rather than trusting the exit code.
pkgutil --payload-files "$pkg" | grep -qx './usr/local/bin/dssone-agent' || {
    echo "build-macos-pkg: the payload does not contain usr/local/bin/dssone-agent" >&2
    exit 1
}
expanded="$work/expanded"
pkgutil --expand "$pkg" "$expanded"
for s in preinstall postinstall; do
    [[ -x "$expanded/Scripts/$s" ]] || {
        echo "build-macos-pkg: $s is missing from the package" >&2
        exit 1
    }
done

echo "build-macos-pkg: wrote $pkg"
echo "build-macos-pkg: the package is UNSIGNED until scripts/sign-macos-pkg.sh signs it; NOT VERIFIED -- never installed on a Mac by this script's author."
