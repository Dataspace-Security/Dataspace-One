#!/usr/bin/env bash
#
# Deterministic release build.
#
# The agent runs on endpoints inside banks. A customer, an auditor, or a
# regulator has to be able to take the binary we shipped, build it themselves
# from the tagged source, and get the same bytes -- otherwise "the agent is
# signed" only means we signed something, not that we signed this.
#
# CI runs this exact script. That is the point: a pipeline nobody can run on
# their own machine is a black box, and the first time you need to reproduce a
# release is the day the pipeline is broken.
#
# Usage:
#   scripts/build-release.sh [version]
#
# Environment:
#   ALLOW_DIRTY=1   build from a modified tree (never for a real release)
#   OUT=dist        output directory
set -euo pipefail

cd "$(dirname "$0")/.."

OUT="${OUT:-dist}"

# --- Provenance inputs -----------------------------------------------------

commit="${COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"

dirty=""
if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    dirty="-dirty"
fi

# An explicitly named version is used verbatim -- that is a caller stating what
# this build is called, and CI naming a tag must not have "-dirty" appended to
# it by a stray untracked file on a runner. The suffix is for the derived case,
# where the version is only a description of the tree it came from.
version="${1:-${VERSION:-}}"
if [ -z "$version" ]; then
    version="$(git describe --tags --exact-match 2>/dev/null || true)"
    if [ -z "$version" ]; then
        version="0.0.0-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
    fi
    version="${version}${dirty}"
fi

if [ -n "$dirty" ] && [ "${ALLOW_DIRTY:-}" != "1" ]; then
    echo "build-release: the working tree has uncommitted changes." >&2
    echo "  A release built from a tree nobody else can check out cannot be reproduced," >&2
    echo "  which is the entire point of this script. Commit first, or set ALLOW_DIRTY=1" >&2
    echo "  if you are only experimenting." >&2
    exit 1
fi

# --- Flags that make the output deterministic ------------------------------
#
# CGO_ENABLED=0  the host's libc and its headers stop being build inputs, and
#                the agent gets a static binary with nothing to resolve on a
#                locked-down endpoint.
# -trimpath      strips the absolute path of the build directory out of the
#                binary. Without it every developer's checkout produces
#                different bytes; verified by building this tree from two
#                different directories.
# -buildid=      the build id is derived from input hashes, which includes
#                paths the linker sees. Clearing it removes the last source of
#                variance and costs nothing we use.
# -s -w          no symbol table, no DWARF. Smaller agent, and the agent's
#                install footprint is a thing customers measure.
# -buildvcs=false
#                Go stamps vcs.revision, vcs.time and vcs.modified into the
#                binary by default, which makes the output depend on git
#                metadata being present rather than only on the source. A source
#                tarball then cannot reproduce a clone's binary -- and a tarball
#                is what an air-gapped customer or a regulator is handed. We
#                stamp the commit ourselves instead, so it is still in there and
#                still printed by `dssonectl version`; it just comes from something
#                anyone can supply.
export CGO_ENABLED=0
export GOFLAGS=-mod=readonly

ldflags="-s -w -buildid= -X main.version=${version} -X main.commit=${commit}"

# --- Targets ---------------------------------------------------------------
#
# The server runs in the control plane, which is Linux. dssonectl is an operator
# tool and follows the operator.
#
# The agent ships for all three, and the difference between them is worth being
# honest about rather than implying parity. Windows is the product: the native
# collectors, USB device identity and the kernel verdict channel are all there.
# The macOS and Linux builds run the portable polling collectors and no
# enforcement shim -- useful for development, for a Linux server, and for
# proving the install flow, not for protecting a bank's laptops. See
# docs/AGENT.md.
#
# dssone-browser-host ships wherever the agent does and for the same architectures:
# the browser spawns it, and `dssone-agent install` registers it with the
# browsers from beside the agent binary (internal/agent/browserinstall).
#
# dssone-session runs in each signed-in person's Windows session: it watches
# their clipboard for the agent (a service cannot see it) and opens .dssenc
# files on a double-click. Built as a GUI program (-H windowsgui) so neither
# opens a console window.
#
# dssone-remote-helper is remote connect's part in each person's desktop
# session (docs/deploy/remote-connect.md). Linux only: it is the one platform
# where the consent card and banner are built, so it is the one it ships for.
targets=(
    "dssone-agent        windows amd64 .exe"
    "dssone-agent        windows arm64 .exe"
    "dssone-agent        windows 386   .exe"
    "dssone-agent        darwin  arm64"
    "dssone-agent        darwin  amd64"
    "dssone-agent        linux   amd64"
    "dssone-agent        linux   arm64"
    "dssone-browser-host windows amd64 .exe"
    "dssone-browser-host windows arm64 .exe"
    "dssone-browser-host windows 386   .exe"
    "dssone-browser-host darwin  arm64"
    "dssone-browser-host darwin  amd64"
    "dssone-browser-host linux   amd64"
    "dssone-browser-host linux   arm64"
    "dssone-session      windows amd64 .exe"
    "dssone-session      windows arm64 .exe"
    "dssone-session      windows 386   .exe"
    "dssone-remote-helper linux  amd64"
    "dssone-remote-helper linux  arm64"
    "dssone-server       linux   amd64"
    "dssone-server       linux   arm64"
    "dssonectl           linux   amd64"
    "dssonectl           darwin  arm64"
    "dssonectl           windows amd64 .exe"
)

rm -rf "$OUT"
mkdir -p "$OUT"

# --- Windows resources -----------------------------------------------------
#
# Every Windows program gets version information (publisher, product,
# description, this version), an application manifest and the product icon
# (scripts/winres.sh), compiled to cmd/<name>/rsrc_windows_<arch>.syso, which
# go build links into the Windows builds only. An unsigned executable with no
# publisher and no manifest is what antivirus heuristics flag. go-winres writes
# no timestamps, so the binaries stay reproducible; the generated files are
# removed again when the build ends.
wincmds=()
for target in "${targets[@]}"; do
    read -r cmd goos _ <<<"$target"
    if [[ "$goos" == windows && " ${wincmds[*]} " != *" $cmd "* ]]; then
        wincmds+=("$cmd")
    fi
done
trap 'scripts/winres.sh --clean "${wincmds[@]}"' EXIT
for cmd in "${wincmds[@]}"; do
    scripts/winres.sh "$cmd" "$version" >/dev/null
done

echo "building ${version} (${commit})"
for target in "${targets[@]}"; do
    read -r cmd goos goarch ext <<<"$target"
    ext="${ext:-}"
    out="${OUT}/${cmd}-${goos}-${goarch}${ext}"

    flags="$ldflags"
    [[ "$cmd" == dssone-session ]] && flags="$ldflags -H windowsgui"
    GOOS="$goos" GOARCH="$goarch" \
        go build -trimpath -buildvcs=false -ldflags "$flags" -o "$out" "./cmd/${cmd}"

    echo "  $(basename "$out")"
done

# --- Checksums -------------------------------------------------------------
#
# Sorted by filename and written with relative paths, so the file itself is
# byte-identical between builds rather than carrying whoever's directory layout
# produced it.
(
    cd "$OUT"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum $(ls | sort) > SHA256SUMS
    else
        shasum -a 256 $(ls | sort) > SHA256SUMS
    fi
)

# --- How to reproduce it ---------------------------------------------------
#
# Shipped beside the binaries. Everything needed to get the same hashes, in the
# file the person checking the hashes already has open.
cat > "${OUT}/BUILD-INFO" <<EOF
version:   ${version}
commit:    ${commit}
toolchain: $(go env GOVERSION)
flags:     -trimpath -buildvcs=false -ldflags "${ldflags}"
winres:    $(grep -m1 '^GO_WINRES=' scripts/winres.sh | cut -d'"' -f2) (Windows resources, scripts/winres.sh)
env:       CGO_ENABLED=0 GOFLAGS=${GOFLAGS}

To reproduce:

  git clone https://github.com/dataspace-security/dssone && cd dssone
  git checkout ${commit}
  scripts/build-release.sh ${version%%-dirty}
  cd dist && sha256sum -c SHA256SUMS

The toolchain is pinned in go.mod, so the version above is what you will get
whichever Go you have installed, provided GOTOOLCHAIN is not set to local.
EOF

echo
cat "${OUT}/SHA256SUMS"

# --- Software bill of materials ---------------------------------------------
#
# ADR-0009's "What is still missing" named this by name: "nothing emits an
# SBOM with the release." CycloneDX over the Go module graph that go.sum
# already pins and verifies.
#
# Deliberately generated after SHA256SUMS is written, not before: an SBOM
# legitimately carries its own generation timestamp and a per-invocation
# serial number (CycloneDX's `serialNumber`, a UUID with no meaning beyond
# uniqueness), which the reproducibility gate correctly expects to differ
# between two otherwise-identical builds -- the same reason BUILD-INFO is
# excluded from that same check, and why both stay out of SHA256SUMS rather
# than forcing the checksum manifest itself to depend on wall-clock time.
# scripts/verify-reproducible.sh excludes it from the byte-for-byte
# comparison for the same reason.
GOTOOLCHAIN=$(awk '/^toolchain /{print $2}' go.mod) go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest
"$(go env GOPATH)/bin/cyclonedx-gomod" mod -json -output "${OUT}/sbom.json" -licenses .
echo "  sbom.json"
