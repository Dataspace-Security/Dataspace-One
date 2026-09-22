#!/usr/bin/env bash
#
# Builds the release twice, from two different directories, and checks the
# binaries are byte-identical.
#
# The second directory matters more than the second build. Building twice in
# place mostly proves the compiler is deterministic, which it is; building from
# a different path is what catches the absolute build directory leaking into the
# binary, which is the failure -trimpath exists to prevent and the one that
# actually bites -- CI and a developer's laptop never share a path.
set -euo pipefail

cd "$(dirname "$0")/.."
root="$(pwd)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Version and commit are stamped into the binary on purpose, so they have to be
# held fixed across the two builds or this would only be measuring that two
# different strings hash differently.
export VERSION=reprotest
export COMMIT=0000000000000000000000000000000000000000
export ALLOW_DIRTY=1

echo "==> first build, in place"
OUT="${work}/a" scripts/build-release.sh >/dev/null

echo "==> second build, from a copy at a different path"
# git archive rather than cp: it copies exactly what is committed, so an
# untracked file cannot quietly make the two trees differ.
mkdir -p "${work}/src"
if git -C "$root" rev-parse HEAD >/dev/null 2>&1 && git -C "$root" diff --quiet HEAD; then
    git -C "$root" archive HEAD | tar -x -C "${work}/src"
else
    # Working tree is dirty, so compare what is actually here. Still a valid
    # reproducibility check; just of an uncommitted tree.
    tar -c --exclude .git --exclude dist --exclude bin --exclude node_modules \
        -C "$root" . | tar -x -C "${work}/src"
fi
(cd "${work}/src" && OUT="${work}/b" scripts/build-release.sh >/dev/null)

echo "==> comparing"
status=0
for binary in "${work}"/a/*; do
    name="$(basename "$binary")"
    # BUILD-INFO records the commit and is expected to differ on a dirty tree.
    [ "$name" = "BUILD-INFO" ] && continue
    # sbom.json carries a generation timestamp and a per-invocation
    # serialNumber (CycloneDX's uniqueness UUID) by design -- see
    # build-release.sh's own comment on why it is written after SHA256SUMS.
    [ "$name" = "sbom.json" ] && continue

    if cmp -s "$binary" "${work}/b/${name}"; then
        echo "  ok         ${name}"
    else
        echo "  DIFFERS    ${name}"
        status=1
    fi
done

if [ "$status" -ne 0 ]; then
    echo
    echo "The release build is not reproducible. Something in the build directory," >&2
    echo "the environment, or the toolchain is leaking into the binary -- which means" >&2
    echo "nobody outside this machine can verify what we shipped." >&2
    exit 1
fi

echo
echo "reproducible: identical bytes from two different paths"
