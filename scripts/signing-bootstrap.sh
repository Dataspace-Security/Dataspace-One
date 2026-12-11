#!/usr/bin/env bash
# Sets up, and later renews, the build's own signing identities with no manual
# steps beyond giving the workflow one token (docs/deploy/internal-signing.md).
# The signing-setup workflow runs this; you can run it by hand too.
#
#   scripts/signing-bootstrap.sh init     make the Windows signing CA and the
#                                         Linux GPG key, and store them
#   scripts/signing-bootstrap.sh renew    reissue the Windows signing
#                                         certificate when it is close to expiry
#
# Everything is stored as GitHub Actions secrets and variables through `gh`:
#
#   secrets  WINDOWS_SIGNING_CERT, WINDOWS_SIGNING_PASSWORD   (scripts/sign-windows.sh)
#            LINUX_GPG_KEY, LINUX_GPG_PASSPHRASE              (sign-linux-packages.sh)
#            SIGNING_ROOT_KEY, SIGNING_ROOT_KEY_PASSPHRASE    (renewal only)
#   variables SIGNING_MODE=internal-ca
#            SIGNING_ROOT_CERT     the public root, base64: the build publishes it
#                                  and the Windows install script trusts it
#            SIGNING_SIGNER_EXPIRES  when the signing certificate expires (UTC date)
#
# Needs GH_TOKEN to be a token allowed to write this repository's secrets and
# variables: the workflow's own GITHUB_TOKEN cannot, so the one manual step is
# saving such a token as the secret SIGNING_ADMIN_TOKEN. Generated passphrases
# come from openssl and are never printed. The root key is stored so renewal
# can run unattended; that is a choice, and the page says what it costs.
#
# Environment: REPO (owner/name; default GITHUB_REPOSITORY), FORCE=1 to replace
# an existing setup (init) or renew early (renew), RENEW_WITHIN_DAYS (default 90).
# For renew, the workflow passes the stored secrets as SIGNING_ROOT_KEY and
# SIGNING_ROOT_KEY_PASSPHRASE.
set -euo pipefail

cmd="${1:-}"
here="$(cd "$(dirname "$0")" && pwd)"
repo="${REPO:-${GITHUB_REPOSITORY:-}}"
[[ -n "$repo" ]] || { echo "signing-bootstrap: set REPO (owner/name) or run it in Actions" >&2; exit 2; }
command -v gh >/dev/null 2>&1 || { echo "signing-bootstrap: gh is not installed" >&2; exit 1; }

set_secret() { gh secret set "$1" --repo "$repo" >/dev/null; } # value on stdin
set_var() { gh variable set "$1" --repo "$repo" --body "$2" >/dev/null; }
have_var() { gh variable get "$1" --repo "$repo" >/dev/null 2>&1; }
expiry_of() { date -u -d "$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)" +%F; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077

case "$cmd" in
init)
    if have_var SIGNING_ROOT_CERT && [[ "${FORCE:-}" != 1 ]]; then
        echo "signing-bootstrap: this repository already has a signing root (SIGNING_ROOT_CERT)." >&2
        echo "  Replacing it makes machines that trusted the old root reject new builds; re-run with FORCE=1 to do it anyway." >&2
        exit 1
    fi
    export ROOT_CA_PASSPHRASE SIGNING_PFX_PASSWORD LINUX_GPG_PASSPHRASE
    ROOT_CA_PASSPHRASE="$(openssl rand -hex 24)"
    SIGNING_PFX_PASSWORD="$(openssl rand -hex 24)"
    LINUX_GPG_PASSPHRASE="$(openssl rand -hex 24)"
    "$here/internal-ca.sh" init "$work/ca" >/dev/null
    KEY_EMAIL="${KEY_EMAIL:-packages@${repo%%/*}.invalid}" "$here/internal-gpg.sh" "$work/gpg" >/dev/null

    base64 -w0 "$work/ca/signing.pfx" | set_secret WINDOWS_SIGNING_CERT
    printf '%s' "$SIGNING_PFX_PASSWORD" | set_secret WINDOWS_SIGNING_PASSWORD
    base64 -w0 "$work/ca/root.key" | set_secret SIGNING_ROOT_KEY
    printf '%s' "$ROOT_CA_PASSPHRASE" | set_secret SIGNING_ROOT_KEY_PASSPHRASE
    set_secret LINUX_GPG_KEY <"$work/gpg/linux-signing.key.asc"
    printf '%s' "$LINUX_GPG_PASSPHRASE" | set_secret LINUX_GPG_PASSPHRASE
    set_var SIGNING_ROOT_CERT "$(base64 -w0 "$work/ca/root.crt")"
    set_var SIGNING_SIGNER_EXPIRES "$(expiry_of "$work/ca/signing.crt")"
    set_var SIGNING_MODE internal-ca
    echo "signing-bootstrap: stored the Windows signing identity and the Linux GPG key in $repo."
    echo "  Windows signing certificate expires $(expiry_of "$work/ca/signing.crt"); it renews itself."
    ;;
renew)
    : "${SIGNING_ROOT_KEY:?renew needs SIGNING_ROOT_KEY (the stored secret)}"
    : "${SIGNING_ROOT_KEY_PASSPHRASE:?renew needs SIGNING_ROOT_KEY_PASSPHRASE}"
    root_b64="$(gh variable get SIGNING_ROOT_CERT --repo "$repo" 2>/dev/null)" ||
        { echo "signing-bootstrap: no SIGNING_ROOT_CERT; run init first" >&2; exit 1; }
    expires="$(gh variable get SIGNING_SIGNER_EXPIRES --repo "$repo" 2>/dev/null || true)"
    within="${RENEW_WITHIN_DAYS:-90}"
    if [[ "${FORCE:-}" != 1 && -n "$expires" ]]; then
        left=$(((($(date -u -d "$expires" +%s)) - $(date -u +%s)) / 86400))
        if ((left > within)); then
            echo "signing-bootstrap: the signing certificate expires $expires ($left days); nothing to do"
            exit 0
        fi
    fi
    mkdir -p "$work/ca"
    printf '%s' "$SIGNING_ROOT_KEY" | base64 -d >"$work/ca/root.key"
    printf '%s' "$root_b64" | base64 -d >"$work/ca/root.crt"
    export ROOT_CA_PASSPHRASE="$SIGNING_ROOT_KEY_PASSPHRASE"
    export SIGNING_PFX_PASSWORD
    SIGNING_PFX_PASSWORD="$(openssl rand -hex 24)"
    "$here/internal-ca.sh" renew "$work/ca" >/dev/null
    base64 -w0 "$work/ca/signing.pfx" | set_secret WINDOWS_SIGNING_CERT
    printf '%s' "$SIGNING_PFX_PASSWORD" | set_secret WINDOWS_SIGNING_PASSWORD
    set_var SIGNING_SIGNER_EXPIRES "$(expiry_of "$work/ca/signing.crt")"
    echo "signing-bootstrap: renewed; the new signing certificate expires $(expiry_of "$work/ca/signing.crt"). Machines need no change: they trust the root."
    ;;
*)
    sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
