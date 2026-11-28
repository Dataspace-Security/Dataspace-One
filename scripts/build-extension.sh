#!/usr/bin/env bash
#
# Package the DSS ONE browser extension as a signed CRX3, the file a Chrome or
# Edge force-install policy installs from when the extension is not in a store.
#
# The extension's ID is fixed by the public key in web/extension/manifest.json
# (internal/agent/browserinstall.ExtensionID). A package installs under that ID
# only when it is signed with the matching private key, which is a CI secret
# and never in this repository. Built with cmd/dssone-crx: there is no Chrome
# in the build to run --pack-extension with.
#
# Usage:
#   DSSONE_EXTENSION_KEY="$(cat key.pem)" scripts/build-extension.sh
#   DSSONE_EXTENSION_KEY_FILE=~/.config/dssone/extension-signing-key.pem scripts/build-extension.sh
#   DEV=1 scripts/build-extension.sh
#
# Environment:
#   DSSONE_EXTENSION_KEY       the PEM private key itself (how CI passes the secret)
#   DSSONE_EXTENSION_KEY_FILE  or a path to it
#   DEV=1                      no key: sign with a throwaway key made now. The
#                              package then has a different ID, which the policy
#                              the agent writes does not name, so it is only for
#                              trying the build and the server's routes.
#   ORIGIN                     also write update.xml for <ORIGIN>/downloads/extension/
#                              (the DSS ONE server writes its own from -base-url;
#                              this is for hosting the package somewhere else)
#   OUT=dist                   output directory; run after build-release.sh,
#                              which empties it
#
# Writes $OUT/dssone.crx and $OUT/SHA256SUMS.extension. Kept out of SHA256SUMS:
# that file is what anyone can rebuild with a Go toolchain, and this package
# needs a key only the release has. Signing is deterministic (RSA PKCS#1 v1.5
# over a zip with fixed timestamps), so the same tree and key give the same
# bytes.
#
# To serve it, put dssone.crx in the server's -agent-dist-dir beside the agent
# binaries; /downloads/extension/dssone.crx and update.xml then answer.
set -euo pipefail

cd "$(dirname "$0")/.."

OUT="${OUT:-dist}"
SRC=web/extension

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/stage"
mkdir -p "$stage" "$OUT"

go build -trimpath -o "$work/dssone-crx" ./cmd/dssone-crx
crxtool="$work/dssone-crx"

# --- The signing key --------------------------------------------------------

dev_flags=()
if [ -n "${DSSONE_EXTENSION_KEY:-}" ]; then
    key="$work/key.pem"
    (umask 077 && printf '%s\n' "$DSSONE_EXTENSION_KEY" >"$key")
elif [ -n "${DSSONE_EXTENSION_KEY_FILE:-}" ]; then
    key="$DSSONE_EXTENSION_KEY_FILE"
elif [ "${DEV:-}" = 1 ]; then
    key="$work/throwaway.pem"
    "$crxtool" genkey -out "$key"
    dev_flags=(-set-manifest-key)
    echo "build-extension: DEV=1, signing with a throwaway key. This package's ID is not" >&2
    echo "  the release ID, so a force-install policy written by the agent will not install it." >&2
else
    echo "build-extension: no signing key. Set DSSONE_EXTENSION_KEY (the PEM) or" >&2
    echo "  DSSONE_EXTENSION_KEY_FILE, or DEV=1 to sign with a throwaway key." >&2
    exit 1
fi

if [ ${#dev_flags[@]} -eq 0 ]; then
    want=$("$crxtool" id -manifest "$SRC/manifest.json")
    have=$("$crxtool" id -key "$key")
    if [ "$want" != "$have" ]; then
        echo "build-extension: the key signs extension $have, but manifest.json's key is $want." >&2
        echo "  Every policy names $want; a package signed by another key would never install." >&2
        exit 1
    fi
fi

# --- What ships -------------------------------------------------------------
#
# The extension's own files only: no tests, package metadata, README, or the
# native host manifest (which the agent writes on each machine).

cp "$SRC/manifest.json" "$stage/"
for f in "$SRC"/*.js "$SRC"/*.png "$SRC"/*.html "$SRC"/*.css; do
    [ -e "$f" ] || continue
    case "$(basename "$f")" in
        vitest.config.js) continue ;;
    esac
    cp "$f" "$stage/"
done
if [ -d "$SRC/_locales" ]; then cp -r "$SRC/_locales" "$stage/"; fi

# --- Pack -------------------------------------------------------------------

read -r id version _ < <("$crxtool" pack -key "$key" -dir "$stage" -out "$OUT/dssone.crx" "${dev_flags[@]}")
echo "  dssone.crx  extension $id version $version"

if [ -n "${ORIGIN:-}" ]; then
    "$crxtool" update-xml -crx "$OUT/dssone.crx" \
        -codebase "${ORIGIN%/}/downloads/extension/dssone.crx" -out "$OUT/update.xml"
    echo "  update.xml  for ${ORIGIN%/}/downloads/extension/"
fi

(
    cd "$OUT"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum dssone.crx >SHA256SUMS.extension
    else
        shasum -a 256 dssone.crx >SHA256SUMS.extension
    fi
)
