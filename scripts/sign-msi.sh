#!/usr/bin/env bash
# Authenticode-sign the agent MSI with osslsigncode, verify it, and record the
# verified file in SIGNATURES (see internal/installers).
#
#   scripts/sign-msi.sh dist/installers/DataspaceOneAgent-x64.msi
#
# Reads the certificate ONLY from the environment, which the workflows fill
# from CI secrets by name:
#   WINDOWS_SIGNING_CERT       base64 of a PKCS#12 (.pfx) with the code-signing
#                              certificate, its chain and private key
#   WINDOWS_SIGNING_PASSWORD   the .pfx password
#   WINDOWS_TIMESTAMP_URL      optional RFC 3161 timestamp server
#                              (default http://timestamp.digicert.com)
#
# Without WINDOWS_SIGNING_CERT it signs nothing, says so, and exits 0: the MSI
# stays unsigned and installers.json will say "signed": false for it. It never
# prints the certificate or the password.
#
# A certificate issued on a hardware token or a cloud HSM (the CA/B Forum has
# required that for new code-signing keys since 2023) has no .pfx to export.
# Then replace the `osslsigncode sign` call with the vendor's signer (Azure
# Trusted Signing, DigiCert KeyLocker, a PKCS#11 engine) and keep the verify
# and SIGNATURES part below as it is. See docs/deploy/installer-signing.md.
set -euo pipefail

msi="${1:?usage: sign-msi.sh <file.msi>}"
dir="$(dirname "$msi")"
name="$(basename "$msi")"

if [[ -z "${WINDOWS_SIGNING_CERT:-}" ]]; then
    echo "${GITHUB_ACTIONS:+::warning::}sign-msi: WINDOWS_SIGNING_CERT is not set; $name stays UNSIGNED"
    exit 0
fi
if ! command -v osslsigncode >/dev/null 2>&1; then
    echo "sign-msi: WINDOWS_SIGNING_CERT is set but osslsigncode is not installed" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
printf '%s' "$WINDOWS_SIGNING_CERT" | base64 -d >"$work/cert.pfx"
# The password goes through a file, not the command line, so it is not in the
# process list.
printf '%s' "${WINDOWS_SIGNING_PASSWORD:-}" >"$work/pass"

osslsigncode sign \
    -pkcs12 "$work/cert.pfx" \
    -readpass "$work/pass" \
    -h sha256 \
    -n "DSS ONE agent" \
    -i "https://dataspacesecurity.com" \
    -ts "${WINDOWS_TIMESTAMP_URL:-http://timestamp.digicert.com}" \
    -in "$msi" -out "$work/signed.msi" >/dev/null

# Verify the signed copy before it replaces the unsigned one: a signature
# that does not verify is not recorded, and the build fails.
osslsigncode verify -in "$work/signed.msi" >"$work/verify.log" 2>&1 || {
    echo "sign-msi: the signed MSI did not verify:" >&2
    grep -v -i "password" "$work/verify.log" >&2 || true
    exit 1
}
mv "$work/signed.msi" "$msi"
# osslsigncode wrote the copy under umask 077 (0600). The server image keeps
# the mode and runs as a non-root user that must read the MSI to hash it, so
# give it back the normal published-file mode.
chmod 0644 "$msi"
umask 022

sum="$(sha256sum "$msi" | awk '{print $1}')"
echo "$sum  $name  authenticode  osslsigncode verify" >>"$dir/SIGNATURES"
chmod 0644 "$dir/SIGNATURES"
echo "sign-msi: $name signed and verified (osslsigncode verify)"
