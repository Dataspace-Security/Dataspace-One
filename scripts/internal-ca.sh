#!/usr/bin/env bash
# Your own code-signing certificate authority, for signing the Windows agent
# without buying a public certificate (docs/deploy/internal-signing.md).
#
#   scripts/internal-ca.sh init   [DIR]   a root CA and a code-signing certificate
#   scripts/internal-ca.sh renew  [DIR]   a new code-signing certificate, same root
#   scripts/internal-ca.sh show   [DIR]   thumbprints and expiry dates
#
# DIR defaults to ./signing-ca (git-ignored). It gets:
#
#   root.key        the root CA's private key, encrypted. KEEP IT OFFLINE: copy
#                   it somewhere safe and take it off the build machine.
#   root.crt        the root certificate. This is the public half you deploy to
#                   every machine that should trust the agent (deploy/gpo/
#                   trust-signing-ca.ps1).
#   signing.key     the code-signing key, encrypted.
#   signing.crt     the code-signing certificate (extended key usage: code signing).
#   signing.pfx     certificate, chain and key in one file: the value of the
#                   WINDOWS_SIGNING_CERT secret (base64) for scripts/sign-windows.sh.
#
# Passphrases come only from the environment, never the command line:
#
#   ROOT_CA_PASSPHRASE     protects root.key (init asks for it when unset)
#   SIGNING_PFX_PASSWORD   protects signing.key and signing.pfx; this is also
#                          the WINDOWS_SIGNING_PASSWORD secret
#
# Optional: CA_NAME (default "Dataspace Security Internal Code Signing Root"),
# SIGNER_NAME (default "Dataspace Security Code Signing"), ORG (default
# "Dataspace Security"), ROOT_DAYS (default 3650), SIGNER_DAYS (default 730).
#
# The root carries the code-signing extended key usage, which Windows treats as a
# limit on everything below it: a machine that trusts this root trusts it for
# code signing and not for TLS, so a leaked root key cannot mint a certificate
# for a website.
#
# What this is and is not: Windows trusts a signature made with it only on
# machines where root.crt is in the Trusted Root store (and the signing
# certificate in Trusted Publishers). Anywhere else the agent is as unsigned as
# before, and SmartScreen still warns. It is for machines you manage.
set -euo pipefail

cmd="${1:-}"
dir="${2:-signing-ca}"
ca_name="${CA_NAME:-Dataspace Security Internal Code Signing Root}"
signer_name="${SIGNER_NAME:-Dataspace Security Code Signing}"
org="${ORG:-Dataspace Security}"
root_days="${ROOT_DAYS:-3650}"
signer_days="${SIGNER_DAYS:-730}"

die() { echo "internal-ca: $*" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || die "openssl is not installed"

# prompt_secret VAR "what" sets VAR from the terminal when it is unset.
prompt_secret() {
    local var="$1" what="$2"
    [[ -n "${!var:-}" ]] && return 0
    [[ -t 0 ]] || die "$var is not set (it is the $what; set it in the environment)"
    read -r -s -p "$what: " "$var"
    echo >&2
    [[ -n "${!var}" ]] || die "$what must not be empty"
    export "${var?}"
}

fingerprint() { openssl x509 -in "$1" -noout -fingerprint -"$2" | cut -d= -f2 | tr -d ':'; }

issue_signer() {
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    umask 077
    prompt_secret SIGNING_PFX_PASSWORD "code-signing key password (also WINDOWS_SIGNING_PASSWORD)"
    prompt_secret ROOT_CA_PASSPHRASE "root CA key passphrase"

    openssl genrsa -aes256 -passout env:SIGNING_PFX_PASSWORD -out "$dir/signing.key" 3072 2>/dev/null
    openssl req -new -key "$dir/signing.key" -passin env:SIGNING_PFX_PASSWORD \
        -subj "/O=$org/CN=$signer_name" -out "$tmp/signing.csr"
    cat >"$tmp/signer.ext" <<EXT
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EXT
    openssl x509 -req -in "$tmp/signing.csr" -CA "$dir/root.crt" -CAkey "$dir/root.key" \
        -passin env:ROOT_CA_PASSPHRASE -CAcreateserial -CAserial "$tmp/root.srl" \
        -days "$signer_days" -sha256 -extfile "$tmp/signer.ext" -out "$dir/signing.crt" 2>/dev/null
    openssl pkcs12 -export -inkey "$dir/signing.key" -passin env:SIGNING_PFX_PASSWORD \
        -in "$dir/signing.crt" -certfile "$dir/root.crt" \
        -name "$signer_name" -passout env:SIGNING_PFX_PASSWORD -out "$dir/signing.pfx"
    chmod 0600 "$dir/signing.key" "$dir/signing.pfx"
}

summary() {
    echo
    echo "Root certificate    $dir/root.crt"
    echo "  SHA-256           $(fingerprint "$dir/root.crt" sha256)"
    echo "  expires           $(openssl x509 -in "$dir/root.crt" -noout -enddate | cut -d= -f2)"
    echo "Signing certificate $dir/signing.crt"
    echo "  SHA-1 thumbprint  $(fingerprint "$dir/signing.crt" sha1)"
    echo "  expires           $(openssl x509 -in "$dir/signing.crt" -noout -enddate | cut -d= -f2)"
}

case "$cmd" in
init)
    [[ ! -e "$dir/root.key" ]] || die "$dir/root.key already exists; use 'renew' to reissue the signing certificate"
    mkdir -p "$dir"
    chmod 0700 "$dir"
    umask 077
    prompt_secret ROOT_CA_PASSPHRASE "root CA key passphrase"
    openssl genrsa -aes256 -passout env:ROOT_CA_PASSPHRASE -out "$dir/root.key" 4096 2>/dev/null
    openssl req -x509 -new -key "$dir/root.key" -passin env:ROOT_CA_PASSPHRASE -sha256 \
        -days "$root_days" -subj "/O=$org/CN=$ca_name" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash" \
        -addext "extendedKeyUsage=codeSigning" \
        -out "$dir/root.crt"
    chmod 0644 "$dir/root.crt"
    issue_signer
    summary
    cat <<MSG

Next:
  1. Move $dir/root.key offline. It is only needed to issue a new signing certificate.
  2. Add the secrets that scripts/sign-windows.sh reads (repository Settings >
     Secrets and variables > Actions):
       WINDOWS_SIGNING_CERT      \$(base64 -w0 $dir/signing.pfx)
       WINDOWS_SIGNING_PASSWORD  the SIGNING_PFX_PASSWORD you chose
  3. Deploy $dir/root.crt and $dir/signing.crt to the machines
     (deploy/gpo/trust-signing-ca.ps1, or Intune; see docs/deploy/internal-signing.md).
MSG
    ;;
renew)
    [[ -f "$dir/root.key" && -f "$dir/root.crt" ]] || die "$dir has no root CA; run 'init' first (or copy root.key and root.crt back in)"
    umask 077
    issue_signer
    summary
    echo
    echo "Update WINDOWS_SIGNING_CERT, and deploy the new $dir/signing.crt to Trusted Publishers."
    ;;
show)
    [[ -f "$dir/root.crt" && -f "$dir/signing.crt" ]] || die "$dir has no certificates; run 'init' first"
    summary
    ;;
*)
    sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
