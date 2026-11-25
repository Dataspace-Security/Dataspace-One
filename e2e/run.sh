#!/usr/bin/env bash
#
# End-to-end smoke test: the real server, a real PostgreSQL, the real console
# in a real Chromium. See e2e/README.md for what it checks and how to extend it.
#
#   make e2e                       # everything: database, seed, build, run
#   DLP_E2E_DATABASE_URL=... make e2e   # against a database you manage
#   DLP_E2E_SKIP_CONSOLE_BUILD=1 make e2e   # reuse web/console/dist
#
# Exit code is the smoke script's: 0 when every route rendered clean and every
# flow completed, 1 otherwise. Everything the run produced -- screenshots, the
# seed summary, the server log -- is left in e2e/out/ for the person reading
# the failure.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT="$ROOT/e2e/out"
mkdir -p "$OUT"
# Screenshots from the last run would otherwise sit beside this run's and a
# missing page would go unnoticed because yesterday's image is still there.
rm -rf "$OUT/light" "$OUT/dark"
rm -f "$OUT/seed.json" "$OUT/server.log" "$OUT/result.json"

# --- Database ---------------------------------------------------------------
#
# The superuser connection the seed bootstraps roles and migrates through.
# Role passwords are deploy/bootstrap.sql's defaults, the same literal every
# local-dev connection string in this repository uses -- this is a throwaway
# database that must never hold real tenant data.
#
# This literal is the shell-side mirror of the Go constant
# storetest.RolePassword: the two are the single source of truth for the
# bootstrap role password, and e2e/cmd/seed's TestRolePasswordDrift pins this
# line to that constant so the two can't silently diverge.
DB_NAME="dlp_e2e"
ROLE_PASSWORD="${DLP_E2E_ROLE_PASSWORD:-change-me-in-production}"
MANAGED_DB=0
if [ -z "${DLP_E2E_DATABASE_URL:-}" ]; then
  MANAGED_DB=1
  DLP_E2E_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/${DB_NAME}?sslmode=disable"
fi
export DLP_E2E_DATABASE_URL
# The run's key-sealing secret: the seed and the server must agree on it, or
# the preflight "sealed values" check refuses a deployment where one sealed
# the tenant signing key under a key the other cannot open. One variable is
# the source of truth for both -- defaulting to the 32 zero-byte development
# secret (this database is throwaway; it never holds real tenant data) and
# overridable for a run that wants to point at a managed key.
#
# Except when the inherited environment already configures the server's key
# sealing in a form sealerFrom (cmd/dssone-server/main.go) will not share with
# the DLP_CA_KEK this script would pass:
#   DLP_KMS_ADDR -- the current key-manager slot; DLP_CA_KEK + DLP_KMS_ADDR
#     is a hard "a deployment has one key, not two" error.
#   DLP_CA_KEK_FILE -- the file form of the inline key; DLP_CA_KEK +
#     DLP_CA_KEK_FILE is a hard "both set; use one" error.
# (The *_NEXT variants are rekey-only, never read at startup, so they don't
# count.) In those cases leave DLP_E2E_CA_KEK unexported and pass no
# DLP_CA_KEK to the server: the sealer is whatever the operator configured.
# The seed's sealer sources (DLP_E2E_CA_KEK and DLP_CA_KEK) are then both
# unset here, so the seed stores its signing key raw -- the KEK-free part of
# the KEK-free-or-operator-KMS mode. An operator inline DLP_CA_KEK (no KMS,
# no _FILE) is not detected: this script's own DLP_E2E_CA_KEK mirrors it,
# which is today's intended behaviour.

log() { printf '\033[1me2e\033[0m %s\n' "$*" >&2; }

KEK_FROM_KMS=0
if [ -n "${DLP_KMS_ADDR:-}" ] || [ -n "${DLP_CA_KEK_FILE:-}" ]; then
  KEK_FROM_KMS=1
  log "operator key configuration detected (DLP_KMS_ADDR/DLP_CA_KEK_FILE); e2e runs KEK-free-or-operator-KMS: not exporting DLP_E2E_CA_KEK, not passing DLP_CA_KEK to the server"
fi
if [ "$KEK_FROM_KMS" = 0 ]; then
  export DLP_E2E_CA_KEK="${DLP_E2E_CA_KEK:-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}"
fi

# Swap the credentials in a postgres:// URL for a bootstrap role's. When the
# URL carries no credentials the swap is a silent no-op, so the function warns
# on stderr (see the comment inside as_role for why that matters).
as_role() {
  local role="$1"
  # The sed below only swaps credentials when the URL carries an '@' between
  # the scheme and the host (its left side is ^postgres(ql)?://...@). A URL
  # with no '@' -- one relying on PGPASSWORD, trust/peer auth, or a
  # ~/.pgpass file -- is exactly what it leaves untouched, so the swap is a
  # silent no-op and the server runs as whatever role that URL actually named
  # (or as no user at all). That misconfiguration would otherwise surface only
  # as an opaque /readyz failure, so name it: no '@' anywhere means there are
  # no credentials for the sed to latch onto.
  if [[ "${DLP_E2E_DATABASE_URL}" != *@* ]]; then
    log "WARN: as_role '${role}': ${DLP_E2E_DATABASE_URL%%\?*} carries no '@' credentials to swap -- the URL passes through unchanged, so the server connects as whatever user (or role) it names, not ${role}:${ROLE_PASSWORD}"
  fi
  printf '%s' "$DLP_E2E_DATABASE_URL" | sed -E "s#^(postgres(ql)?://)[^@]*@#\\1${role}:${ROLE_PASSWORD}@#"
}

if ! command -v psql >/dev/null; then
  log "psql is not on PATH; the seed needs it to run deploy/bootstrap.sql"
  exit 1
fi

if [ "$MANAGED_DB" = 1 ] && ! psql "$DLP_E2E_DATABASE_URL" -Atqc 'select 1' >/dev/null 2>&1; then
  log "creating database ${DB_NAME}"
  if ! sudo -n -u postgres createdb "$DB_NAME" 2>/dev/null; then
    # No passwordless sudo (a developer laptop, a CI runner with Postgres in a
    # container): fall back to the superuser over TCP, which the URL above
    # already assumes works.
    MAINT_URL="$(printf '%s' "$DLP_E2E_DATABASE_URL" | sed -E "s#/${DB_NAME}\\?#/postgres?#")"
    psql "$MAINT_URL" -Atqc "create database ${DB_NAME}"
  fi
fi

# --- Seed -------------------------------------------------------------------
# The seed writes its JSON summary to stdout, so it must be a real binary:
# `go run` re-execs the compiled program and, on some sandboxes, the child's
# redirected /dev/stdout is already closed by the time it writes, which is a
# spurious "bad file descriptor" after every table was seeded. Same prebuild
# pattern as the server below.
log "bootstrapping, migrating and seeding ${DLP_E2E_DATABASE_URL%%\?*}"
go build -o "$OUT/seed" ./e2e/cmd/seed
"$OUT/seed" > "$OUT/seed.json"

# --- Builds -----------------------------------------------------------------
if [ "${DLP_E2E_SKIP_CONSOLE_BUILD:-0}" = 1 ] && [ -f web/console/dist/index.html ]; then
  log "reusing web/console/dist (DLP_E2E_SKIP_CONSOLE_BUILD=1)"
else
  log "building the console"
  (cd web/console && npm run build >"$OUT/console-build.log" 2>&1) || {
    tail -40 "$OUT/console-build.log" >&2
    log "console build failed; see $OUT/console-build.log"
    exit 1
  }
fi

log "building the server"
go build -o "$OUT/dssone-server" ./cmd/dssone-server

# --- Server -----------------------------------------------------------------
PORT="$(node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')"
BASE_URL="http://127.0.0.1:${PORT}"
# -dev-principal needs a shared secret of at least 16 characters; the console's
# Access token tab is what the smoke test pastes it into.
DEV_TOKEN="${DLP_E2E_DEV_TOKEN:-e2e-dev-token-0123456789}"
DEV_PRINCIPAL="acme-india:samiran@acme.in"
# The smoke test exercises the combined platform, not just DLP: the patch
# control plane needs a key sealer and a store, or it answers 503 and the four
# /patches routes fail safe (correct behaviour, but then untested). So enable
# it with the run's development KEK (DLP_E2E_CA_KEK, set above) and a
# throwaway repo directory under e2e/out/. DLP_CA_KEK mirrors the same
# variable rather than a second default that could drift from the seed's --
# one source of truth, or the preflight "sealed values" check could fail with
# one key when the other sealed the tenant signing key.
PATCH_REPO="${DLP_E2E_PATCH_REPO_DIR:-$OUT/patch-repo}"
mkdir -p "$PATCH_REPO"

# The environment the server runs with. DLP_CA_KEK mirrors the run's
# development KEK unless the inherited environment brings operator key
# configuration (KEK_FROM_KMS, decided above), in which case it is simply
# absent and the server's sealer is the operator's key manager.
SERVER_ENV=(
  DLP_DATABASE_URL="$(as_role dlp_app)"
  DLP_SYSTEM_DATABASE_URL="$(as_role dlp_system)"
  DLP_DEV_TOKEN="$DEV_TOKEN"
  DLP_PATCH_REPO_DIR="$PATCH_REPO"
)
if [ "$KEK_FROM_KMS" = 0 ]; then
  SERVER_ENV+=(DLP_CA_KEK="$DLP_E2E_CA_KEK")
fi

SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

log "starting dssone-server on ${BASE_URL} as ${DEV_PRINCIPAL}"
env \
  "${SERVER_ENV[@]}" \
  "$OUT/dssone-server" \
    -addr "127.0.0.1:${PORT}" \
    -console-dir web/console/dist \
    -dev-principal "$DEV_PRINCIPAL" \
    >"$OUT/server.log" 2>&1 &
SERVER_PID=$!

# /healthz answers as soon as the listener is up; /readyz additionally proves
# the database pool works, which is the thing the seed could have broken.
for _ in $(seq 1 60); do
  if curl -fsS "${BASE_URL}/readyz" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    tail -30 "$OUT/server.log" >&2
    log "dssone-server exited before it was ready; see $OUT/server.log"
    exit 1
  fi
  sleep 0.5
done
if ! curl -fsS "${BASE_URL}/readyz" >/dev/null 2>&1; then
  tail -30 "$OUT/server.log" >&2
  log "dssone-server did not become ready within 30s; see $OUT/server.log"
  exit 1
fi

# --- Smoke ------------------------------------------------------------------
log "running e2e/smoke.mjs"
set +e
E2E_BASE_URL="$BASE_URL" \
E2E_TOKEN="$DEV_TOKEN" \
E2E_OUT="$OUT" \
E2E_SEED="$OUT/seed.json" \
E2E_NAV="$ROOT/web/console/src/lib/nav.ts" \
  node e2e/smoke.mjs
SMOKE_STATUS=$?
set -e

# --- UI gate ----------------------------------------------------------------
# The all-routes layout and consistency gate: overflow at 375/1024/1568,
# open panels fixed and in the viewport, contrast, fonts, style counts.
# Skippable for a fast flow-only run (DLP_E2E_SKIP_UI_GATE=1); a failure
# classifies the same way the smoke test does -- the run fails, the details
# sit in e2e/out/ui-gate/result.json. Set E2E_UI_GATE_PENDING to newline-
# separated notes for failures the in-flight theme-token work is expected to
# clear: they are reported, not re-classified.
GATE_STATUS=0
if [ "${DLP_E2E_SKIP_UI_GATE:-0}" = 1 ]; then
  log "skipping the UI gate (DLP_E2E_SKIP_UI_GATE=1)"
else
  log "running e2e/ui-gate.mjs"
  set +e
  E2E_BASE_URL="$BASE_URL" \
  E2E_TOKEN="$DEV_TOKEN" \
  E2E_OUT="$OUT" \
  E2E_NAV="$ROOT/web/console/src/lib/nav.ts" \
  node e2e/ui-gate.mjs
  GATE_STATUS=$?
  set -e
fi

if [ "$SMOKE_STATUS" -ne 0 ] || [ "$GATE_STATUS" -ne 0 ]; then
  log "FAILED (smoke ${SMOKE_STATUS}, ui-gate ${GATE_STATUS}); screenshots in $OUT, gate details in $OUT/ui-gate/result.json, server log in $OUT/server.log"
else
  log "passed; screenshots in $OUT, gate details in $OUT/ui-gate/result.json"
fi
exit $(( SMOKE_STATUS + GATE_STATUS > 0 ? 1 : 0 ))
