#!/usr/bin/env bash
# Windows resources for a DSS One program: VERSIONINFO (publisher, product,
# description, version), an application manifest and the product icon,
# compiled into cmd/<name>/rsrc_windows_<arch>.syso, which `go build` links
# into that program for GOOS=windows only (the file-name suffix limits it).
#
#   scripts/winres.sh <cmd-name> [version]     e.g. scripts/winres.sh dssone-agent 0.2.41
#   scripts/winres.sh --clean <cmd-name>...    remove the generated .syso files
#
# Run it before `go build` in every build that makes a Windows binary
# (scripts/build-release.sh, scripts/build-setup-exe.sh, the deploy workflow).
# An executable with no version information, publisher or manifest is one of
# the things antivirus machine-learning models weigh against a file; a signed
# one with them is what a legitimate installer looks like.
#
# The .syso files are generated, never committed (.gitignore): they carry the
# build's version, so a committed copy would either be wrong or change on every
# build. A plain `go build` without this script still works; the program just
# has no resources.
#
# The tool is pinned, and run with `go run pkg@version`, the way this repo runs
# its other Go tools (no tool directive in go.mod). Its output is
# deterministic -- no timestamps -- so scripts/verify-reproducible.sh still
# holds; the go-winres version is a build input like the toolchain.
set -euo pipefail
cd "$(dirname "$0")/.."

GO_WINRES="github.com/tc-hib/go-winres@v0.3.3"
ARCHS="amd64,arm64,386"
ICON="deploy/msi/dssone.png" # the product mark (web/site/site-assets/img/favicon.svg), 256x256

if [[ "${1:-}" == "--clean" ]]; then
    shift
    for c in "$@"; do rm -f "cmd/$c"/rsrc_windows_*.syso; done
    exit 0
fi

cmd="${1:?usage: winres.sh <cmd-name> [version] | --clean <cmd-name>...}"
version="${2:-${VERSION:-0.0.0}}"

# What each shipped Windows program says about itself. gui: a windowed
# program (system DPI awareness, common controls v6 for its message boxes).
# admin: the manifest asks for administrator rights when it starts.
product="DSS One Agent"
gui=0 admin=0
case "$cmd" in
dssone-agent)
    desc="DSS One Agent service"
    file="dssone-agent.exe" ;;
dssone-session)
    desc="DSS One session helper"
    file="dssone-session.exe" gui=1 ;;
dssone-browser-host)
    desc="DSS One browser extension host"
    file="dssone-browser-host.exe" ;;
dssonectl)
    desc="DSS One command-line tool"
    file="dssonectl.exe" ;;
dssone-setup)
    # It installs the MSI machine-wide, so Windows asks for administrator
    # rights before it starts (cmd/dssone-setup).
    product="DSS One Agent Setup"
    desc="DSS One Agent Setup"
    file="DSSOneSetup.exe" gui=1 admin=1 ;;
*)
    echo "winres: no Windows resources defined for $cmd (add it to scripts/winres.sh)" >&2
    exit 1 ;;
esac
[[ -d "cmd/$cmd" ]] || { echo "winres: cmd/$cmd does not exist" >&2; exit 1; }

# The version goes into JSON and into VERSIONINFO strings: refuse anything
# that is not a plain version so nothing needs escaping.
if [[ ! "$version" =~ ^[A-Za-z0-9.+_-]+$ ]]; then
    echo "winres: unusable version '$version'" >&2
    exit 1
fi
# VERSIONINFO's fixed part is four numbers: take the leading a.b.c[.d] of the
# version (v1.2.3 -> 1.2.3.0, 0.0.0-abc-dirty -> 0.0.0.0); the strings keep
# the whole version.
numeric="0.0.0.0"
if [[ "${version#v}" =~ ^([0-9]+)(\.([0-9]+))?(\.([0-9]+))?(\.([0-9]+))? ]]; then
    n=("${BASH_REMATCH[1]}" "${BASH_REMATCH[3]:-0}" "${BASH_REMATCH[5]:-0}" "${BASH_REMATCH[7]:-0}")
    for i in 0 1 2 3; do
        # Each part is 16 bits; 10# keeps a leading zero from reading as octal.
        if (( 10#${n[i]} > 65535 )); then n[i]=65535; else n[i]=$((10#${n[i]})); fi
    done
    numeric="${n[0]}.${n[1]}.${n[2]}.${n[3]}"
fi

if (( gui )); then dpi="system"; ccv6=true; else dpi="unaware"; ccv6=false; fi
if (( admin )); then level="administrator"; else level="as invoker"; fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$ICON" "$work/icon.png"
cat >"$work/winres.json" <<EOF
{
  "RT_GROUP_ICON": {
    "APP": { "0000": "icon.png" }
  },
  "RT_MANIFEST": {
    "#1": {
      "0409": {
        "description": "$desc",
        "minimum-os": "win10",
        "execution-level": "$level",
        "ui-access": false,
        "auto-elevate": false,
        "dpi-awareness": "$dpi",
        "use-common-controls-v6": $ccv6
      }
    }
  },
  "RT_VERSION": {
    "#1": {
      "0000": {
        "fixed": { "file_version": "$numeric", "product_version": "$numeric" },
        "info": {
          "0409": {
            "CompanyName": "Dataspace Security",
            "FileDescription": "$desc",
            "FileVersion": "$version",
            "InternalName": "${file%.exe}",
            "LegalCopyright": "© Dataspace Security",
            "OriginalFilename": "$file",
            "ProductName": "$product",
            "ProductVersion": "$version"
          }
        }
      }
    }
  }
}
EOF

rm -f "cmd/$cmd"/rsrc_windows_*.syso
go run "$GO_WINRES" make --in "$work/winres.json" --arch "$ARCHS" --out "cmd/$cmd/rsrc"
echo "winres: cmd/$cmd ($desc, $version, $level)"
