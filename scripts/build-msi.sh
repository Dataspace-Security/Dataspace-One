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
# MSI compares major.minor.build (at most 255.255.65535) and ignores anything
# else, so a version like 0.0.0-abc1234 is not one it can order.
if ! [[ "$VERSION" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}$ ]]; then
    echo "build-msi: VERSION must be major.minor.build, got '$VERSION'" >&2
    exit 1
fi
OUT="${OUT:-dist/msi}"
SRC="deploy/msi/dataspace-dlp-agent.wxs"

# The MSI carries binaries rather than building them, so that what ships is what
# `make release` produced and verified reproducible -- not a second build with
# its own timestamps.
need=(dist/dssone-agent-windows-amd64.exe dist/dssone-browser-host-windows-amd64.exe dist/dssone-session-windows-amd64.exe)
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
cp "${need[2]}" "$staging/dssone-session.exe"

# The signed enforcement minifilter, when this build has one (Microsoft
# attestation-signed .sys and .cat, with the INF): dist/driver/. Without it
# the MSI installs a monitor-only agent on Windows.
with_driver=0
if [[ -f dist/driver/dssonefilter.sys && -f dist/driver/dssonefilter.inf && -f dist/driver/dssonefilter.cat ]]; then
    mkdir -p "$staging/driver"
    cp dist/driver/dssonefilter.sys dist/driver/dssonefilter.inf dist/driver/dssonefilter.cat "$staging/driver/"
    with_driver=1
    echo "build-msi: including the enforcement driver from dist/driver"
fi
cp "$SRC" "$staging/"

# -a x64: the package installs a 64-bit binary into ProgramFiles64Folder, and a
# 32-bit MSI doing that is redirected to Program Files (x86) by the installer.
# The default template is Intel, which msiinfo reports and nothing else would.
( cd "$staging" && wixl -a x64 -D Version="$VERSION" -D WithDriver="$with_driver" -o "../DataspaceOneAgent.msi" \
    "$(basename "$SRC")" )

# wixl ignores HideTarget on a CustomAction, so set the bit (0x2000) itself
# on the two actions whose command lines carry a secret; the check below
# fails the build if this did not take. The WiX toolset honours the
# attribute in the .wxs, so this is a no-op there.
if command -v msibuild >/dev/null 2>&1 && command -v msiinfo >/dev/null 2>&1; then
    ca=$(msiinfo export "$OUT/DataspaceOneAgent.msi" CustomAction 2>/dev/null | tr -d '\r' || true)
    for name in RunAgentInstall RunAgentUninstall; do
        t=$(awk -F'\t' -v n="$name" '$1 == n { print $2 }' <<<"$ca")
        [ -n "$t" ] || continue
        if (( (t & 0x2000) == 0 )); then
            msibuild "$OUT/DataspaceOneAgent.msi" -q "UPDATE \`CustomAction\` SET \`Type\` = $((t | 0x2000)) WHERE \`Action\` = '$name'"
        fi
    done
fi

# Give every program in the package the product's version in the File table.
# wixl leaves it empty, which makes each one an unversioned file, and Windows
# Installer replaces an unversioned file only if the copy on disk was never
# modified. An agent that has updated itself in place has been modified, so
# during an upgrade the new package decided "leave it" at costing time, the
# old package was then removed, and RunAgentInstall failed with error 2753
# (file not marked for installation) and the whole install with 1603. With a
# version the new file replaces any unversioned copy and any older one.
if command -v msibuild >/dev/null 2>&1 && command -v msiinfo >/dev/null 2>&1; then
    keys=$(msiinfo export "$OUT/DataspaceOneAgent.msi" File 2>/dev/null | tr -d '\r' | awk -F'\t' 'NR > 3 && ($3 ~ /\.exe$/ || $3 ~ /\.sys$/) { print $1 }' || true)
    for key in $keys; do
        msibuild "$OUT/DataspaceOneAgent.msi" -q "UPDATE \`File\` SET \`Version\` = '$VERSION' WHERE \`File\` = '$key'"
    done
fi

echo "build-msi: wrote $OUT/DataspaceOneAgent.msi"
echo "build-msi: NOT VERIFIED -- this package has never been installed on Windows."

# Check the package rather than trusting the exit code above.
#
# Every one of these is a failure wixl reported nothing about. The Binary check
# is the one that caught a real defect: a custom action pointing at an extension
# DLL that was not in the package, which builds cleanly and fails on every
# install.
if command -v msiinfo >/dev/null 2>&1; then
    actions=$(msiinfo export "$OUT/DataspaceOneAgent.msi" CustomAction 2>/dev/null | tr -d '\r' || true)
    if grep -q "WixCA" <<<"$actions"; then
        echo "build-msi: a custom action references WixCA, which is not shipped in this package" >&2
        exit 1
    fi
    if ! grep -q "dssone_agent.exe" <<<"$actions"; then
        echo "build-msi: no custom action runs the agent, so the package installs files and enrols nothing" >&2
        exit 1
    fi
    # The actions whose command lines carry a secret (the enrolment token,
    # a proxy password, the uninstall code) must have HideTarget, type bit
    # 0x2000: without it Windows Installer writes the formatted command line,
    # secret included, into the verbose log. MsiHiddenProperties alone does
    # not cover a custom action's target. wixl drops attributes it does not
    # know without a word, so the bit is checked here, in the built table.
    for name in RunAgentInstall RunAgentUninstall; do
        type=$(awk -F'\t' -v n="$name" '$1 == n { print $2 }' <<<"$actions")
        if [ -z "$type" ]; then
            echo "build-msi: no $name custom action" >&2
            exit 1
        fi
        if (( (type & 0x2000) == 0 )); then
            echo "build-msi: $name (type $type) lacks HideTarget, so its command line, secret included, is written to the installer log" >&2
            exit 1
        fi
    done
    # Captured first, not piped into grep -q: with `set -o pipefail` a matching
    # grep -q exits early, SIGPIPEs msiinfo, and the pipeline reports failure
    # for a check that passed. That cost ten minutes; it is written down so it
    # costs nobody else any.
    props=$(msiinfo export "$OUT/DataspaceOneAgent.msi" Property 2>/dev/null || true)
    if ! grep -q "MsiHiddenProperties.*TOKEN" <<<"$props"; then
        echo "build-msi: TOKEN is not hidden, so the enrollment token would be written to the world-readable installer log" >&2
        exit 1
    fi
    # Every program carries the product version, so an upgrade replaces the
    # copy on disk (see the File table note above).
    files=$(msiinfo export "$OUT/DataspaceOneAgent.msi" File 2>/dev/null | tr -d '\r' || true)
    unversioned=$(awk -F'\t' -v v="$VERSION" 'NR > 3 && ($3 ~ /\.exe$/ || $3 ~ /\.sys$/) && $5 != v { print $1 }' <<<"$files")
    if [ -n "$unversioned" ]; then
        echo "build-msi: these programs have no File version, so an upgrade over a self-updated agent can skip them and fail with error 2753: $unversioned" >&2
        exit 1
    fi
    # The version is what MajorUpgrade compares. A package that ignored it
    # (the source once hard-coded 0.0.0.0) installs beside the last one rather
    # than replacing it.
    if ! grep -qE "^ProductVersion[[:space:]]+${VERSION//./\\.}[[:space:]]*$" <<<"$props"; then
        echo "build-msi: the package's ProductVersion is not $VERSION, so it would not upgrade the previous one" >&2
        exit 1
    fi
    # The agent's actions are deferred, and a deferred action is only legal
    # between InstallInitialize (1500) and InstallFinalize (6600). wixl once
    # placed one at 1402 without a word; Windows would refuse the package.
    # msiinfo writes CRLF rows. Left in, the CR makes the sequence numbers below
    # strings: awk compares them as text and `[ -ge ]` errors, which an `if`
    # reads as false -- so the ordering checks passed without being made.
    sequence=$(msiinfo export "$OUT/DataspaceOneAgent.msi" InstallExecuteSequence 2>/dev/null | tr -d '\r' || true)
    if awk -F'\t' '$1 ~ /^RunAgent/ && ($3 <= 1500 || $3 >= 6600) { bad = 1 } END { exit !bad }' <<<"$sequence"; then
        echo "build-msi: an agent action is sequenced outside InstallInitialize..InstallFinalize, where a deferred action is not allowed" >&2
        exit 1
    fi
    summary=$(msiinfo suminfo "$OUT/DataspaceOneAgent.msi" 2>/dev/null || true)
    if ! grep -q "Template: x64" <<<"$summary"; then
        echo "build-msi: not an x64 package, so ProgramFiles64Folder would be redirected to Program Files (x86)" >&2
        exit 1
    fi
    # Every action the sequence names must exist. wixl drops a custom action
    # it does not support from the CustomAction table and keeps it in the
    # sequence, and Windows refuses such a package outright.
    actions_ids=$(awk -F'\t' 'NR > 3 { print $1 }' <<<"$actions")
    for name in $(awk -F'\t' 'NR > 3 && $1 ~ /^RunAgent|Agent$/ { print $1 }' <<<"$sequence"); do
        if ! grep -qx "$name" <<<"$actions_ids"; then
            echo "build-msi: the sequence runs $name, which is not in the CustomAction table" >&2
            exit 1
        fi
    done
    # The running agent must be stopped before its file is replaced: a
    # ServiceControl row that stops DSSOneAgent on install, which Windows'
    # StopServices runs before InstallFiles; and one that stops and deletes
    # DataspaceDLPAgent, the service agents before the DSS One name
    # registered, so an upgrade never leaves the old agent running.
    controls=$(msiinfo export "$OUT/DataspaceOneAgent.msi" ServiceControl 2>/dev/null | tr -d '\r' || true)
    if ! grep -q "DSSOneAgent" <<<"$controls"; then
        echo "build-msi: no ServiceControl stops DSSOneAgent, so the MSI cannot replace a running agent" >&2
        exit 1
    fi
    if ! grep -q "DataspaceDLPAgent" <<<"$controls"; then
        echo "build-msi: no ServiceControl removes the legacy DataspaceDLPAgent service, so an upgrade would leave it running" >&2
        exit 1
    fi
    stop_seq=$(awk -F'\t' '$1 == "StopServices" { print $3 }' <<<"$sequence")
    files_seq=$(awk -F'\t' '$1 == "InstallFiles" { print $3 }' <<<"$sequence")
    if [ -z "$stop_seq" ] || [ "$stop_seq" -ge "$files_seq" ]; then
        echo "build-msi: StopServices is not sequenced before InstallFiles" >&2
        exit 1
    fi
    # The .dssenc association: without it a double-click on an encrypted
    # file asks which program to use.
    registry=$(msiinfo export "$OUT/DataspaceOneAgent.msi" Registry 2>/dev/null | tr -d '\r' || true)
    if ! grep -q 'shell\\open\\command.*dssone-session.exe" open "%1"' <<<"$registry"; then
        echo "build-msi: the .dssenc file type is not registered to dssone-session open" >&2
        exit 1
    fi
    # The session helper starts for every person at sign-in; without it a
    # Windows machine has no clipboard protection at all.
    if ! grep -q 'CurrentVersion\\Run.DataspaceOneSession.*dssone-session.exe' <<<"$registry"; then
        echo "build-msi: dssone-session is not started at sign-in, so the clipboard is not protected" >&2
        exit 1
    fi
    # The enrolled-machine search behind the launch condition. Without it a
    # repair or same-version reinstall on an enrolled machine demands a code.
    locator=$(msiinfo export "$OUT/DataspaceOneAgent.msi" RegLocator 2>/dev/null | tr -d '\r' || true)
    if ! grep -q 'SOFTWARE\\DSSONE.DeviceID' <<<"$locator"; then
        echo "build-msi: AGENT_IDENTITY has no registry search, so an enrolled machine is not recognised" >&2
        exit 1
    fi
    # And the legacy key, so an upgrade of a machine enrolled by an agent
    # before the DSS One name is recognised too.
    if ! grep -q 'SOFTWARE\\Dataspace\\DLP.DeviceID' <<<"$locator"; then
        echo "build-msi: AGENT_IDENTITY does not search the legacy key, so an upgraded machine is not recognised" >&2
        exit 1
    fi
    echo "build-msi: package checks passed (self-contained custom actions, token hidden, x64, version $VERSION, actions in sequence, .dssenc association, session helper at sign-in, enrolled-machine search)"
fi
