#!/usr/bin/env bash
# GPG-sign the agent's .rpm packages (rpm --addsign), verify each with rpm -K
# against the exported public key, and record the verified files in
# SIGNATURES (see internal/installers).
#
#   scripts/sign-linux-packages.sh dist/installers
#
# The .deb packages are not signed one by one: apt does not check package
# signatures, it checks the repository's, so scripts/build-linux-repo.sh signs
# the apt repository (InRelease, Release.gpg) instead, and installers.json
# lists each .deb as unsigned beside a signed apt repository.
#
# Reads the key ONLY from the environment, filled by the workflow from CI
# secrets by name:
#   LINUX_GPG_KEY          ASCII-armoured private signing key
#   LINUX_GPG_PASSPHRASE   its passphrase (empty if it has none)
#
# Without LINUX_GPG_KEY nothing is signed; the packages stay UNSIGNED, exit 0.
# Needs rpmsign and rpm (the "rpm" package on Debian/Ubuntu ships both).
set -euo pipefail

dir="${1:?usage: sign-linux-packages.sh <dir>}"

if [[ -z "${LINUX_GPG_KEY:-}" ]]; then
    echo "${GITHUB_ACTIONS:+::warning::}sign-linux-packages: LINUX_GPG_KEY is not set; the .rpm packages stay UNSIGNED"
    exit 0
fi
for tool in gpg rpmsign rpm; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "sign-linux-packages: LINUX_GPG_KEY is set but $tool is not installed" >&2
        exit 1
    }
done

shopt -s nullglob
rpms=("$dir"/dssone-agent-*.rpm)
if [[ ${#rpms[@]} -eq 0 ]]; then
    echo "sign-linux-packages: no .rpm in $dir"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
export GNUPGHOME="$work/gnupg"
mkdir -p "$GNUPGHOME"
printf '%s\n' "$LINUX_GPG_KEY" | gpg --batch --quiet --import
fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ -n "$fpr" ]] || { echo "sign-linux-packages: LINUX_GPG_KEY holds no secret key" >&2; exit 1; }
printf '%s' "${LINUX_GPG_PASSPHRASE:-}" >"$work/pass"

# rpmsign drives gpg itself; the passphrase comes from a file, never argv,
# through the extra-arguments hook rpm's default sign command keeps.
rpm_defs=(
    --define "_gpg_name $fpr"
    --define "_gpg_path $GNUPGHOME"
    --define "_gpg_digest_algo sha256"
    --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $work/pass"
)

# A separate rpm database holding only the public key, so rpm -K checks the
# signature against this key and nothing the runner happened to trust.
gpg --batch --armor --export "$fpr" >"$work/pub.asc"
mkdir -p "$work/rpmdb"
rpm --dbpath "$work/rpmdb" --initdb
rpm --dbpath "$work/rpmdb" --import "$work/pub.asc"

for f in "${rpms[@]}"; do
    rpmsign "${rpm_defs[@]}" --addsign "$f" >/dev/null
    out="$(rpm --dbpath "$work/rpmdb" -K "$f")"
    echo "  $out"
    # "digests signatures OK" -- anything else (NOT OK, NOKEY, missing) fails.
    grep -Eq ':.*(signatures|pgp).*OK$' <<<"$out" && ! grep -q "NOT OK\|NOKEY" <<<"$out" || {
        echo "sign-linux-packages: $(basename "$f") did not verify" >&2
        exit 1
    }
    # rpmsign rewrites the package under this script's umask 077 (0600);
    # published files must stay world-readable for the server image.
    chmod 0644 "$f"
    echo "$(sha256sum "$f" | awk '{print $1}')  $(basename "$f")  gpg  rpm -K" >>"$dir/SIGNATURES"
done
chmod 0644 "$dir/SIGNATURES"
echo "sign-linux-packages: ${#rpms[@]} .rpm signed and verified (rpm -K)"
