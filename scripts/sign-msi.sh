#!/usr/bin/env bash
# Kept for older docs and pipelines: signing is scripts/sign-windows.sh, which
# signs any .exe, .dll or .msi with the configured signer (SIGNING_MODE),
# verifies it and records it in SIGNATURES.
exec "$(dirname "$0")/sign-windows.sh" "$@"
