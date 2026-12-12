#!/usr/bin/env bash
# Your own GPG key for signing the Linux packages and the apt/yum repository,
# so no purchased certificate is involved (docs/deploy/internal-signing.md).
#
#   scripts/internal-gpg.sh [DIR]
#
# DIR defaults to ./signing-gpg (git-ignored). It gets:
#
#   linux-signing.key.asc   the PRIVATE key, ASCII-armoured: the value of the
#                           LINUX_GPG_KEY secret. Keep a copy offline.
#   linux-signing.pub.asc   the public key. The build publishes it for you as
#                           dssone-archive-keyring.gpg and RPM-GPG-KEY-dssone
#                           (scripts/build-linux-repo.sh), so clients fetch it
#                           from your console; this file is for your records
#                           and for pinning the fingerprint.
#
# The passphrase comes from the environment, never the command line:
#   LINUX_GPG_PASSPHRASE   protects the private key (the same name the signing
#                          workflow reads); leave it unset only for a throwaway.
# Optional: KEY_NAME (default "Dataspace Security Package Signing"), KEY_EMAIL
# (default packages@localhost.invalid: set your own), KEY_EXPIRY (default 3y).
set -euo pipefail

dir="${1:-signing-gpg}"
name="${KEY_NAME:-Dataspace Security Package Signing}"
email="${KEY_EMAIL:-packages@localhost.invalid}"
expiry="${KEY_EXPIRY:-3y}"

command -v gpg >/dev/null 2>&1 || { echo "internal-gpg: gpg is not installed" >&2; exit 1; }
[[ ! -e "$dir/linux-signing.key.asc" ]] || { echo "internal-gpg: $dir/linux-signing.key.asc already exists; remove it to make a new key" >&2; exit 1; }

umask 077
mkdir -p "$dir"
chmod 0700 "$dir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 0700 "$GNUPGHOME"

# RSA, not an elliptic-curve key: the oldest rpm and apt versions still in
# service verify RSA signatures, and not all of them verify Ed25519.
pass="${LINUX_GPG_PASSPHRASE:-}"
{
    echo "Key-Type: RSA"
    echo "Key-Length: 4096"
    echo "Key-Usage: sign"
    echo "Name-Real: $name"
    echo "Name-Email: $email"
    echo "Expire-Date: $expiry"
    if [[ -n "$pass" ]]; then
        echo "Passphrase: $pass"
    else
        echo "%no-protection"
    fi
    echo "%commit"
} >"$work/params"
gpg --batch --quiet --generate-key "$work/params" 2>"$work/gpg.log" || { cat "$work/gpg.log" >&2; exit 1; }

fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ -n "$fpr" ]] || { echo "internal-gpg: key generation failed" >&2; exit 1; }

printf '%s' "$pass" >"$work/pass"
gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$work/pass" \
    --export-secret-keys --armor "$fpr" >"$dir/linux-signing.key.asc"
gpg --batch --quiet --export --armor "$fpr" >"$dir/linux-signing.pub.asc"
chmod 0600 "$dir/linux-signing.key.asc"
chmod 0644 "$dir/linux-signing.pub.asc"

echo "Fingerprint  $fpr"
echo "Expires      $(gpg --batch --with-colons --list-keys "$fpr" | awk -F: '$1 == "pub" { print $7 }' | xargs -I{} date -u -d @{} +%F 2>/dev/null || echo "in $expiry")"
cat <<MSG

Next:
  1. Keep a copy of $dir/linux-signing.key.asc offline.
  2. Add the secrets that scripts/sign-linux-packages.sh and build-linux-repo.sh read
     (repository Settings > Secrets and variables > Actions):
       LINUX_GPG_KEY         the whole contents of $dir/linux-signing.key.asc
       LINUX_GPG_PASSPHRASE  the passphrase you set (empty if none)
  3. Clients fetch the public key from your console (docs/deploy/linux.md);
     compare its fingerprint with the one above when you first install.
MSG
