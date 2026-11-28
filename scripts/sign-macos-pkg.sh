#!/usr/bin/env bash
# Sign the agent's macOS package with a Developer ID Installer certificate,
# notarize it with Apple, staple the ticket, verify all of it, and record the
# verified file in SIGNATURES (see internal/installers). Needs a Mac.
#
#   scripts/sign-macos-pkg.sh dist/installers/DataspaceOneAgent-0.1.0.pkg
#
# The binaries inside must already carry a Developer ID Application signature
# with the hardened runtime, or Apple refuses to notarize: build the package
# with CODESIGN_IDENTITY set (scripts/build-macos-pkg.sh), after
# scripts/macos-keychain.sh has imported the certificates.
#
# Reads credentials ONLY from the environment, which the workflows fill from
# CI secrets by name:
#   APPLE_INSTALLER_IDENTITY   the "Developer ID Installer: … (TEAMID)" identity
#                              in the keychain macos-keychain.sh made
#   APPLE_NOTARY_APPLE_ID      Apple ID used for notarytool
#   APPLE_NOTARY_PASSWORD      an app-specific password for that Apple ID
#   APPLE_NOTARY_TEAM_ID       the developer team ID
#
# Without an installer identity nothing is signed and the package stays
# UNSIGNED, exit 0. Signed without the notary credentials, it is recorded as
# developer-id (signed, not notarized), never as notarized.
set -euo pipefail

pkg="${1:?usage: sign-macos-pkg.sh <file.pkg>}"
dir="$(dirname "$pkg")"
name="$(basename "$pkg")"

if [[ -z "${APPLE_INSTALLER_IDENTITY:-}" ]]; then
    echo "${GITHUB_ACTIONS:+::warning::}sign-macos-pkg: no Developer ID Installer identity; $name stays UNSIGNED"
    exit 0
fi
if [[ "$(uname -s)" != Darwin ]]; then
    echo "sign-macos-pkg: needs macOS (productsign, notarytool, stapler)" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

productsign --sign "$APPLE_INSTALLER_IDENTITY" --timestamp "$pkg" "$work/signed.pkg"
pkgutil --check-signature "$work/signed.pkg" | tee "$work/check.txt"
grep -q "Developer ID Installer" "$work/check.txt" || {
    echo "sign-macos-pkg: the package is not signed with a Developer ID Installer certificate" >&2
    exit 1
}

scheme="developer-id"
verified="pkgutil --check-signature"
if [[ -n "${APPLE_NOTARY_APPLE_ID:-}" && -n "${APPLE_NOTARY_PASSWORD:-}" && -n "${APPLE_NOTARY_TEAM_ID:-}" ]]; then
    # --wait returns when Apple has decided; a rejection exits non-zero after
    # printing the submission ID, whose log `notarytool log` shows.
    xcrun notarytool submit "$work/signed.pkg" \
        --apple-id "$APPLE_NOTARY_APPLE_ID" \
        --password "$APPLE_NOTARY_PASSWORD" \
        --team-id "$APPLE_NOTARY_TEAM_ID" \
        --wait --timeout 30m | tee "$work/notary.txt"
    grep -q "status: Accepted" "$work/notary.txt" || {
        echo "sign-macos-pkg: Apple did not accept the package for notarization" >&2
        exit 1
    }
    xcrun stapler staple "$work/signed.pkg"
    xcrun stapler validate "$work/signed.pkg"
    # What Gatekeeper itself decides for an installer package.
    spctl --assess --type install -vv "$work/signed.pkg"
    scheme="developer-id+notarized"
    verified="pkgutil --check-signature; xcrun stapler validate; spctl --assess --type install"
else
    echo "sign-macos-pkg: APPLE_NOTARY_* not set; $name is signed but NOT notarized"
fi

mv "$work/signed.pkg" "$pkg"
chmod 0644 "$pkg"
sum="$(shasum -a 256 "$pkg" | awk '{print $1}')"
echo "$sum  $name  $scheme  $verified" >>"$dir/SIGNATURES"
chmod 0644 "$dir/SIGNATURES"
echo "sign-macos-pkg: $name $scheme, verified by $verified"
