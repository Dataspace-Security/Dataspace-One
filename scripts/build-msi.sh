#!/usr/bin/env bash
# Build the Windows installer for the agent.
#
# Needs the WiX toolset (candle/light on Windows) or msitools (wixl elsewhere).
#
# It builds. It has never been installed: there is no Windows machine here.
#
# And read this before trusting a green exit code. wixl implements a subset of
# WiX and is quiet about the rest -- the first version of the source used
# WixQuietExec, and wixl built it into a package whose Binary table was empty,
# so every install would have failed at the point of running it. msiinfo found
# that; the build did not. The source is plain MSI now, with no extension
# library, and this script checks the result rather than trusting it.
#
#   macOS/Linux:  brew install msitools   /   apt-get install wixl
#   Windows:      the WiX Toolset, then candle + light
set -euo pipefail

VERSION="${VERSION:-0.0.0}"
OUT="${OUT:-dist/msi}"
SRC="deploy/msi/dataspace-dlp-agent.wxs"

# The MSI carries binaries rather than building them, so that what ships is what
# `make release` produced and verified reproducible -- not a second build with
# its own timestamps.
need=(dist/dssone-agent-windows-amd64.exe dist/dssone-browser-host-windows-amd64.exe)
for f in "${need[@]}"; do
    if [[ ! -f "$f" ]]; then
        echo "build-msi: missing $f; run 'make release' first" >&2
        exit 1
    fi
done

if ! command -v wixl >/dev/null 2>&1; then
    cat >&2 <<'MSG'
build-msi: wixl not found.

The installer source is deploy/msi/dataspace-dlp-agent.wxs. It has never been
built or run -- see the verification note at the top of it.

  macOS:  brew install msitools
  Debian: apt-get install wixl
MSG
    exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT"

# wixl resolves File/@Source relative to its working directory.
staging="$OUT/staging"
mkdir -p "$staging"
cp "${need[0]}" "$staging/dssone-agent.exe"
cp "${need[1]}" "$staging/dssone-browser-host.exe"
cp "$SRC" "$staging/"

# -a x64: the package installs a 64-bit binary into ProgramFiles64Folder, and a
# 32-bit MSI doing that is redirected to Program Files (x86) by the installer.
# The default template is Intel, which msiinfo reports and nothing else would.
( cd "$staging" && wixl -a x64 -D Version="$VERSION" -o "../DataspaceOneAgent.msi" \
    "$(basename "$SRC")" )

echo "build-msi: wrote $OUT/DataspaceOneAgent.msi"
echo "build-msi: NOT VERIFIED -- this package has never been installed on Windows."

# Check the package rather than trusting the exit code above.
#
# Every one of these is a failure wixl reported nothing about. The Binary check
# is the one that caught a real defect: a custom action pointing at an extension
# DLL that was not in the package, which builds cleanly and fails on every
# install.
if command -v msiinfo >/dev/null 2>&1; then
    actions=$(msiinfo export "$OUT/DataspaceOneAgent.msi" CustomAction 2>/dev/null || true)
    if grep -q "WixCA" <<<"$actions"; then
        echo "build-msi: a custom action references WixCA, which is not shipped in this package" >&2
        exit 1
    fi
    if ! grep -q "dssone_agent.exe" <<<"$actions"; then
        echo "build-msi: no custom action runs the agent, so the package installs files and enrols nothing" >&2
        exit 1
    fi
    # Captured first, not piped into grep -q: with `set -o pipefail` a matching
    # grep -q exits early, SIGPIPEs msiinfo, and the pipeline reports failure
    # for a check that passed. That cost ten minutes; it is written down so it
    # costs nobody else any.
    props=$(msiinfo export "$OUT/DataspaceOneAgent.msi" Property 2>/dev/null || true)
    if ! grep -q "MsiHiddenProperties.*TOKEN" <<<"$props"; then
        echo "build-msi: TOKEN is not hidden, so the enrollment token would be written to the world-readable installer log" >&2
        exit 1
    fi
    summary=$(msiinfo suminfo "$OUT/DataspaceOneAgent.msi" 2>/dev/null || true)
    if ! grep -q "Template: x64" <<<"$summary"; then
        echo "build-msi: not an x64 package, so ProgramFiles64Folder would be redirected to Program Files (x86)" >&2
        exit 1
    fi
    echo "build-msi: package checks passed (self-contained custom actions, token hidden, x64)"
fi
