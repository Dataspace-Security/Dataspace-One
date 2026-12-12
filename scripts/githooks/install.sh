#!/usr/bin/env bash
# Links this repository's hooks into its own hooks directory. A machine-wide
# core.hooksPath (the DSS ONE agent's managed hooks) chains to these, so they
# run either way; this never changes core.hooksPath.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
dir="$(git rev-parse --git-common-dir)/hooks"
mkdir -p "$dir"
for h in pre-commit pre-push; do
  ln -sf "$root/scripts/githooks/$h" "$dir/$h"
  echo "installed $dir/$h"
done
