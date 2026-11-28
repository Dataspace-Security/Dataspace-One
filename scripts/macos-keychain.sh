#!/usr/bin/env bash
# Import the Developer ID certificates into a throwaway keychain on a CI Mac,
# and print the identities to export for the signing steps (names only, never
# key material). Needs a Mac.
#
# Reads ONLY from the environment, filled by the workflow from CI secrets:
#   APPLE_DEVELOPER_ID_APPLICATION            base64 .p12: Developer ID Application
#                                             certificate + key (codesign, binaries)
#   APPLE_DEVELOPER_ID_APPLICATION_PASSWORD   its .p12 password
#   APPLE_DEVELOPER_ID_INSTALLER              base64 .p12: Developer ID Installer
#                                             certificate + key (productsign, the .pkg)
#   APPLE_DEVELOPER_ID_INSTALLER_PASSWORD     its .p12 password
#
# Writes CODESIGN_IDENTITY and APPLE_INSTALLER_IDENTITY to $GITHUB_ENV when the
# matching certificate was imported; with neither secret it does nothing and
# the package is built and published UNSIGNED.
set -euo pipefail

if [[ -z "${APPLE_DEVELOPER_ID_APPLICATION:-}" && -z "${APPLE_DEVELOPER_ID_INSTALLER:-}" ]]; then
    echo "${GITHUB_ACTIONS:+::warning::}macos-keychain: no Apple Developer ID secrets; the .pkg stays UNSIGNED"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
keychain="$RUNNER_TEMP/dssone-signing.keychain-db"
# A random password for a keychain that lives for this job only.
kcpass="$(openssl rand -hex 24)"
security create-keychain -p "$kcpass" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$kcpass" "$keychain"
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')

import() { # <base64 p12> <password>
    printf '%s' "$1" | base64 --decode >"$work/cert.p12"
    security import "$work/cert.p12" -k "$keychain" -P "$2" \
        -T /usr/bin/codesign -T /usr/bin/productsign >/dev/null
    rm -f "$work/cert.p12"
}
[[ -n "${APPLE_DEVELOPER_ID_APPLICATION:-}" ]] &&
    import "$APPLE_DEVELOPER_ID_APPLICATION" "${APPLE_DEVELOPER_ID_APPLICATION_PASSWORD:-}"
[[ -n "${APPLE_DEVELOPER_ID_INSTALLER:-}" ]] &&
    import "$APPLE_DEVELOPER_ID_INSTALLER" "${APPLE_DEVELOPER_ID_INSTALLER_PASSWORD:-}"
security set-key-partition-list -S apple-tool:,apple: -s -k "$kcpass" "$keychain" >/dev/null

identity() { # <prefix> → the first identity whose name starts with it
    security find-identity -v "$keychain" | sed -n "s/.*\"\($1[^\"]*\)\".*/\1/p" | head -1
}
app="$(identity "Developer ID Application")"
inst="$(security find-identity -v -p basic "$keychain" | sed -n 's/.*"\(Developer ID Installer[^"]*\)".*/\1/p' | head -1)"
[[ -n "$app" ]] && echo "CODESIGN_IDENTITY=$app" >>"$GITHUB_ENV" && echo "macos-keychain: binaries will be signed by $app"
[[ -n "$inst" ]] && echo "APPLE_INSTALLER_IDENTITY=$inst" >>"$GITHUB_ENV" && echo "macos-keychain: the package will be signed by $inst"
if [[ -z "$app" || -z "$inst" ]]; then
    echo "macos-keychain: needs both a Developer ID Application and a Developer ID Installer identity to notarize; whatever is missing stays unsigned"
fi
