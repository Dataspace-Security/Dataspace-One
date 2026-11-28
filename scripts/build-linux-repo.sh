#!/usr/bin/env bash
# Write apt and yum repository metadata for the agent's .deb and .rpm, rooted
# at the download directory itself, and sign it when a key is configured.
#
#   scripts/build-linux-repo.sh dist/installers
#
# The server serves the agent folder at /downloads/agent/, so a machine can
# install from it as a repository (docs/deploy/linux.md):
#
#   apt (flat repository):
#     deb [signed-by=/usr/share/keyrings/dssone-archive-keyring.gpg] https://ONE/downloads/agent ./
#   dnf/yum:
#     baseurl=https://ONE/downloads/agent/   gpgkey=https://ONE/downloads/agent/RPM-GPG-KEY-dssone
#
# Writes Packages, Packages.gz and Release (apt-ftparchive) and repodata/
# (createrepo_c), each when its tool is installed. With LINUX_GPG_KEY (and
# LINUX_GPG_PASSPHRASE) from CI secrets it also writes InRelease, Release.gpg
# and repodata/repomd.xml.asc, verifies each against the exported public key
# with gpgv, exports that key as dssone-archive-keyring.gpg (binary, for apt)
# and RPM-GPG-KEY-dssone (armoured, for dnf), and records the verified files
# in SIGNATURES. Without the key the metadata is UNSIGNED and installers.json
# says so; apt then needs [trusted=yes] and dnf gpgcheck=0, which the docs
# call out.
#
# Run after sign-linux-packages.sh: the metadata carries each package's hash,
# and signing an .rpm changes it.
set -euo pipefail

dir="${1:?usage: build-linux-repo.sh <dir>}"
cd "$dir"

shopt -s nullglob
debs=(dssone-agent_*.deb)
rpms=(dssone-agent-*.rpm)
rm -rf Packages Packages.gz Release Release.gpg InRelease repodata \
    dssone-archive-keyring.gpg RPM-GPG-KEY-dssone

wrote=0
if [[ ${#debs[@]} -gt 0 ]]; then
    if command -v apt-ftparchive >/dev/null 2>&1; then
        TMPDIR_RELEASE="$(mktemp)"
        apt-ftparchive packages . >Packages
        gzip -9n <Packages >Packages.gz
        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin="DSS ONE" \
            -o APT::FTPArchive::Release::Label="DSS ONE agent" \
            -o APT::FTPArchive::Release::Description="DSS ONE endpoint agent" \
            release . >"$TMPDIR_RELEASE"
        # Written elsewhere, then moved: redirected straight to ./Release, the
        # shell creates an empty Release first and apt-ftparchive lists it.
        mv "$TMPDIR_RELEASE" Release; chmod 644 Release
        echo "build-linux-repo: apt metadata for ${#debs[@]} .deb"
        wrote=1
    else
        echo "build-linux-repo: apt-ftparchive not installed; no apt metadata" >&2
    fi
fi
if [[ ${#rpms[@]} -gt 0 ]]; then
    if command -v createrepo_c >/dev/null 2>&1; then
        createrepo_c --quiet --simple-md-filenames --no-database . >/dev/null
        echo "build-linux-repo: yum metadata for ${#rpms[@]} .rpm"
        wrote=1
    else
        echo "build-linux-repo: createrepo_c not installed; no yum metadata" >&2
    fi
fi
[[ $wrote == 1 ]] || { echo "build-linux-repo: no repository metadata written"; exit 0; }

if [[ -z "${LINUX_GPG_KEY:-}" ]]; then
    echo "${GITHUB_ACTIONS:+::warning::}build-linux-repo: LINUX_GPG_KEY is not set; the repository metadata is UNSIGNED"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
export GNUPGHOME="$work/gnupg"
mkdir -p "$GNUPGHOME"
printf '%s\n' "$LINUX_GPG_KEY" | gpg --batch --quiet --import
fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ -n "$fpr" ]] || { echo "build-linux-repo: LINUX_GPG_KEY holds no secret key" >&2; exit 1; }
printf '%s' "${LINUX_GPG_PASSPHRASE:-}" >"$work/pass"
sign() { gpg --batch --yes --pinentry-mode loopback --passphrase-file "$work/pass" -u "$fpr" --digest-algo sha256 "$@"; }

umask 022
gpg --batch --export "$fpr" >dssone-archive-keyring.gpg
gpg --batch --armor --export "$fpr" >RPM-GPG-KEY-dssone

record() { # <file> <how>
    echo "$(sha256sum "$1" | awk '{print $1}')  $1  gpg  $2" >>SIGNATURES
}
if [[ -f Release ]]; then
    sign --clearsign -o InRelease Release
    sign --armor --detach-sign -o Release.gpg Release
    gpgv --keyring ./dssone-archive-keyring.gpg InRelease
    gpgv --keyring ./dssone-archive-keyring.gpg Release.gpg Release
    record InRelease "gpgv --keyring dssone-archive-keyring.gpg InRelease"
fi
if [[ -f repodata/repomd.xml ]]; then
    sign --armor --detach-sign -o repodata/repomd.xml.asc repodata/repomd.xml
    gpgv --keyring ./dssone-archive-keyring.gpg repodata/repomd.xml.asc repodata/repomd.xml
    record repodata/repomd.xml.asc "gpgv --keyring dssone-archive-keyring.gpg repomd.xml.asc repomd.xml"
fi
echo "build-linux-repo: repository metadata signed and verified (gpgv) by $fpr"
