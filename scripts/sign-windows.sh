#!/usr/bin/env bash
# Authenticode-sign Windows files (the agent's programs, the MSI, the setup
# exe), verify each, and record each verified file in SIGNATURES beside it
# (see internal/installers).
#
#   scripts/sign-windows.sh dist/dssone-agent-windows-amd64.exe dist/...
#   scripts/sign-windows.sh dist/installers/DataspaceOneAgent-x64.msi
#
# Takes any number of .exe, .dll and .msi files. Each one is signed into a
# private copy, verified with `osslsigncode verify`, and only then moved over
# the original and recorded:
#
#   <sha256>  <file>  authenticode  osslsigncode verify
#
# A file that does not verify is left as it was (unsigned), nothing is
# recorded for it, and the script fails.
#
# Which signer: SIGNING_MODE (a workflow variable, not a secret).
#
#   (unset)             "pfx" when WINDOWS_SIGNING_CERT is set; otherwise
#                       nothing is signed, the script says so and exits 0, and
#                       installers.json says "signed": false.
#   none                sign nothing (as above), whatever else is set.
#   pfx                 osslsigncode with a PKCS#12 file:
#     WINDOWS_SIGNING_CERT       base64 of the .pfx (certificate, chain, key)
#     WINDOWS_SIGNING_PASSWORD   the .pfx password
#   internal-ca         The same, for a certificate from your own CA
#                       (scripts/internal-ca.sh; docs/deploy/internal-signing.md):
#                       it needs the same two secrets, and verifies each
#                       signature against the root certificate in the .pfx's
#                       chain, since your root is in no public trust store.
#   sslcom-esigner      SSL.com eSigner cloud signing (CodeSignTool). STUB.
#   certum-simplysign   Certum SimplySign cloud signing (PKCS#11). STUB.
#
# Every mode:
#   WINDOWS_TIMESTAMP_URL      optional RFC 3161 timestamp server
#                              (default http://timestamp.digicert.com; "none"
#                              signs without one, for tests: a signature with
#                              no timestamp stops being valid when the
#                              certificate expires)
#
# A certificate issued since 2023 lives on a hardware token or a cloud HSM
# (CA/B Forum baseline requirements), so it has no .pfx to export: "pfx" then
# does not apply and a cloud mode is needed. The two cloud modes below are
# stubs: they name what they need and fail clearly, and are finished by
# replacing the body of their sign_* function with the vendor's signer; the
# verify and SIGNATURES part stays as it is. See docs/deploy/installer-signing.md.
#
# Secrets come ONLY from the environment, which the workflows fill from CI
# secrets by name. Nothing here prints a certificate, key or password.
set -euo pipefail

if (($# == 0)); then
    echo "usage: sign-windows.sh <file.exe|file.dll|file.msi>..." >&2
    exit 2
fi
for f in "$@"; do
    case "$f" in
    *.exe | *.EXE | *.dll | *.DLL | *.msi | *.MSI) ;;
    *) echo "sign-windows: $f is not an .exe, .dll or .msi" >&2; exit 2 ;;
    esac
    [[ -f "$f" ]] || { echo "sign-windows: $f does not exist" >&2; exit 2; }
done

mode="${SIGNING_MODE:-}"
if [[ -z "$mode" ]]; then
    if [[ -n "${WINDOWS_SIGNING_CERT:-}" ]]; then mode=pfx; else mode=none; fi
fi

timestamp="${WINDOWS_TIMESTAMP_URL:-http://timestamp.digicert.com}"
ts_args=(-ts "$timestamp")
[[ "$timestamp" == none ]] && ts_args=()
description="${SIGN_DESCRIPTION:-DSS One Agent}"
info_url="https://dataspacesecurity.com"

# require VAR... fails, naming every missing variable, when any is unset.
require() {
    local missing=()
    for v in "$@"; do
        [[ -n "${!v:-}" ]] || missing+=("$v")
    done
    if ((${#missing[@]})); then
        echo "sign-windows: SIGNING_MODE=$mode needs ${missing[*]} (docs/deploy/installer-signing.md)" >&2
        exit 1
    fi
}

# --- Signers ---------------------------------------------------------------
#
# Each takes <input> <output>: write a signed copy of input to output, or fail.

setup_pfx() {
    require WINDOWS_SIGNING_CERT
    printf '%s' "$WINDOWS_SIGNING_CERT" | base64 -d >"$work/cert.pfx"
    # The password goes through a file, not the command line, so it is not in
    # the process list.
    printf '%s' "${WINDOWS_SIGNING_PASSWORD:-}" >"$work/pass"
}

# internal-ca signs exactly as pfx does. Its certificate chains to a root that
# is in no public trust store, so the root travelling in the .pfx (the last
# certificate of the chain) is what verification trusts.
setup_internal_ca() {
    setup_pfx
    openssl pkcs12 -in "$work/cert.pfx" -passin "file:$work/pass" -cacerts -nokeys \
        -out "$work/chain.pem" 2>/dev/null
    grep -q 'BEGIN CERTIFICATE' "$work/chain.pem" || {
        echo "sign-windows: SIGNING_MODE=internal-ca, but the .pfx holds no CA certificate (run scripts/internal-ca.sh, which includes the root)" >&2
        exit 1
    }
}
sign_internal_ca() { sign_pfx "$@"; }

sign_pfx() {
    osslsigncode sign \
        -pkcs12 "$work/cert.pfx" \
        -readpass "$work/pass" \
        -h sha256 \
        -n "$description" \
        -i "$info_url" \
        "${ts_args[@]}" \
        -in "$1" -out "$2" >/dev/null
}

# SSL.com eSigner, through SSL.com's CodeSignTool (Java 11+). NOT IMPLEMENTED.
#
#   ESIGNER_USERNAME       the SSL.com account that owns the certificate
#   ESIGNER_PASSWORD       its password
#   ESIGNER_CREDENTIAL_ID  the eSigner credential ID of the code-signing certificate
#   ESIGNER_TOTP_SECRET    the eSigner TOTP secret, for unattended signing
#                          (enrolled for automated signing in the SSL.com account)
#   CODESIGNTOOL_DIR       where CodeSignTool is unpacked (CodeSignTool.sh)
#
# To finish it: download CodeSignTool from SSL.com, then here run
#   CodeSignTool.sh sign -username=... -password=... -credential_id=...
#     -totp_secret=... -input_file_path="$1" -output_dir_path=<dir>
# and move <dir>/<name> to "$2" (check the flags against SSL.com's current
# CodeSignTool documentation). CodeSignTool takes the password on its command
# line, so run it where the process list is not shared, or use SSL.com's
# container, which reads them from its environment. eSigner timestamps with
# SSL.com's own server.
setup_sslcom_esigner() {
    require ESIGNER_USERNAME ESIGNER_PASSWORD ESIGNER_CREDENTIAL_ID ESIGNER_TOTP_SECRET CODESIGNTOOL_DIR
    echo "sign-windows: SIGNING_MODE=sslcom-esigner is configured, but its integration is a stub and signs nothing yet." >&2
    echo "  Finish sign_sslcom_esigner in scripts/sign-windows.sh (CodeSignTool sign ...); the verify and SIGNATURES steps are already there." >&2
    exit 1
}
sign_sslcom_esigner() { exit 1; }

# Certum SimplySign (cloud key), through osslsigncode and Certum's PKCS#11
# library. NOT IMPLEMENTED.
#
#   CERTUM_PKCS11_MODULE   path to Certum's SimplySign PKCS#11 library (.so),
#                          from Certum's SimplySign software for Linux
#   CERTUM_CERT_FILE       the code-signing certificate and its chain (PEM)
#   CERTUM_KEY_ID          the key on the token, as a PKCS#11 URI
#                          (pkcs11:token=...;object=...)
#   CERTUM_PIN             optional token PIN, if the module asks for one
#
# SimplySign unlocks the key for a session with a one-time code from Certum's
# mobile app, so unattended CI needs whatever Certum supports for that (a
# session opened before the job, or Certum's API for it); without it this
# cannot run in a workflow. To finish it, here run
#   osslsigncode sign -pkcs11module "$CERTUM_PKCS11_MODULE"
#     -certs "$CERTUM_CERT_FILE" -key "$CERTUM_KEY_ID" -h sha256
#     -n "$description" -i "$info_url" -ts "$timestamp" -in "$1" -out "$2"
# (osslsigncode 2.x; older ones take -pkcs11engine as well).
setup_certum_simplysign() {
    require CERTUM_PKCS11_MODULE CERTUM_CERT_FILE CERTUM_KEY_ID
    echo "sign-windows: SIGNING_MODE=certum-simplysign is configured, but its integration is a stub and signs nothing yet." >&2
    echo "  Finish sign_certum_simplysign in scripts/sign-windows.sh (osslsigncode -pkcs11module ...); the verify and SIGNATURES steps are already there." >&2
    exit 1
}
sign_certum_simplysign() { exit 1; }

# --- Run -------------------------------------------------------------------

case "$mode" in
none)
    for f in "$@"; do
        echo "${GITHUB_ACTIONS:+::warning::}sign-windows: no signer configured (WINDOWS_SIGNING_CERT or SIGNING_MODE); $(basename "$f") stays UNSIGNED"
    done
    exit 0 ;;
pfx | internal-ca | sslcom-esigner | certum-simplysign) ;;
*)
    echo "sign-windows: unknown SIGNING_MODE '$mode' (pfx, internal-ca, sslcom-esigner, certum-simplysign or none)" >&2
    exit 1 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
fn="${mode//-/_}"
"setup_$fn"

# Every mode verifies with osslsigncode.
if ! command -v osslsigncode >/dev/null 2>&1; then
    echo "sign-windows: SIGNING_MODE=$mode, but osslsigncode (which verifies every signature) is not installed" >&2
    exit 1
fi

for f in "$@"; do
    dir="$(dirname "$f")"
    name="$(basename "$f")"
    signed="$work/signed-$name"
    rm -f "$signed"
    "sign_$fn" "$f" "$signed"

    # Verify the signed copy before it replaces the unsigned one: a signature
    # that does not verify is not recorded, and the build fails.
    verify_args=(-in "$signed")
    # A public certificate verifies against the system's trust store. An
    # internal root is in none, so trust the root this build signed with, and
    # the system's CAs as well, for the timestamp server's certificate.
    if [[ "$mode" == internal-ca ]]; then
        cat "$work/chain.pem" "${SSL_CERT_FILE:-/etc/ssl/certs/ca-certificates.crt}" >"$work/trust.pem" 2>/dev/null ||
            cp "$work/chain.pem" "$work/trust.pem"
        verify_args=(-CAfile "$work/trust.pem" "${verify_args[@]}")
    fi
    osslsigncode verify "${verify_args[@]}" >"$work/verify.log" 2>&1 || {
        echo "sign-windows: the signed $name did not verify:" >&2
        grep -v -i "password" "$work/verify.log" >&2 || true
        exit 1
    }
    mv "$signed" "$f"
    # The copy was written under umask 077 (0600). The server image keeps the
    # mode and runs as a non-root user that must read the file to hash and
    # serve it, so give it back the normal published-file mode.
    case "$name" in
    *.msi | *.MSI) chmod 0644 "$f" ;;
    *) chmod 0755 "$f" ;;
    esac

    sum="$(sha256sum "$f" | awk '{print $1}')"
    echo "$sum  $name  authenticode  osslsigncode verify" >>"$dir/SIGNATURES"
    chmod 0644 "$dir/SIGNATURES"
    echo "sign-windows: $name signed ($mode) and verified (osslsigncode verify)"
done
