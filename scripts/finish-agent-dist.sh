#!/usr/bin/env bash
# Finish an agent download directory for the server (-agent-dist-dir): write
# installers.json for the packaged installers in it, then SHA256SUMS over
# every file at its top level, sorted, with relative names.
#
#   scripts/finish-agent-dist.sh stage/agent 0.1.42
#
# Run it last, after the installers are built and signed: installers.json
# takes "signed" only from SIGNATURES lines whose hash matches the file (see
# internal/installers), and the server refuses to start when installers.json
# and SHA256SUMS disagree with the files. A build without signing secrets
# lists every installer as unsigned.
set -euo pipefail

dir="${1:?usage: finish-agent-dist.sh <dir> <version x.y.z>}"
version="${2:?usage: finish-agent-dist.sh <dir> <version x.y.z>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
abs="$(cd "$dir" && pwd)"

(cd "$root" && go run ./cmd/dssone-installer-manifest -dir "$abs" -version "$version")

# Top-level regular files only: repodata/ is a directory, and its files are
# covered by the signed repomd.xml rather than by this list.
(
    cd "$dir"
    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SIGNATURES -printf '%f\n' |
        LC_ALL=C sort | xargs -r sha256sum >SHA256SUMS
)
echo "finish-agent-dist: wrote $dir/SHA256SUMS"
