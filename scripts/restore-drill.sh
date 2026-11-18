#!/usr/bin/env bash
#
# Restore drill: migrate a scratch database, dump it, restore the dump into a
# second database, and run `dssone-server -verify` against both. Fails unless
# both reports are clean. The steps are the ones in docs/runbooks/restore-drill.md.
#
# UNVERIFIED: never executed by the author. Read it before you trust it.
#
# What it proves: the dump/restore path and the -verify command work end to end
# against a fresh schema. What it does NOT prove: that your production dump,
# data volume or key handling are sound. A fresh database holds no sealed values
# (nothing has started a server against it), so "sealed values" is trivially
# clean here. Run the runbook against a real backup for that.
#
# Environment (nothing is a flag, nothing is read from the server's own config):
#   PGHOST, PGPORT, PGUSER, PGPASSWORD   a PostgreSQL SUPERUSER, used by psql,
#                                        pg_dump and pg_restore (standard libpq
#                                        variables). PGPORT defaults to 5432.
#   DRILL_ROLE_PASSWORD                  password for the three application
#                                        roles; hex characters only (it is
#                                        placed in a URL). Default: random.
#   DSSONE_SERVER                        path to the server binary.
#                                        Default: ./dssone-server
set -euo pipefail

cd "$(dirname "$0")/.."

: "${PGHOST:?set PGHOST (and PGUSER, PGPASSWORD) for a PostgreSQL superuser}"
: "${PGUSER:?set PGUSER}"
: "${PGPASSWORD:?set PGPASSWORD}"
export PGHOST PGUSER PGPASSWORD
export PGPORT="${PGPORT:-5432}"

server="${DSSONE_SERVER:-./dssone-server}"
[ -x "$server" ] || { echo "restore-drill: $server is not an executable; build it first: go build -o dssone-server ./cmd/dssone-server" >&2; exit 2; }

role_pw="${DRILL_ROLE_PASSWORD:-$(openssl rand -hex 16)}"
case "$role_pw" in *[!0-9a-fA-F]*) echo "restore-drill: DRILL_ROLE_PASSWORD must be hex characters only" >&2; exit 2 ;; esac

suffix="$$"
src_db="drill_src_${suffix}"
dst_db="drill_dst_${suffix}"
work="$(mktemp -d)"

cleanup() {
  rm -rf "$work"
  psql -v ON_ERROR_STOP=0 -d postgres -qc "drop database if exists \"${src_db}\"" >/dev/null 2>&1 || true
  psql -v ON_ERROR_STOP=0 -d postgres -qc "drop database if exists \"${dst_db}\"" >/dev/null 2>&1 || true
}
trap cleanup EXIT

url() { # url <role> <database>
  echo "postgres://$1:${role_pw}@${PGHOST}:${PGPORT}/$2?sslmode=${PGSSLMODE:-disable}"
}

# The key never leaves this process's environment and is discarded at exit.
export DLP_CA_KEK
DLP_CA_KEK="$(openssl rand -base64 32)"

verify() { # verify <database> <label>
  echo "==> -verify against $2"
  local out="$work/verify-$2.txt"
  if ! DLP_DATABASE_URL="$(url dlp_app "$1")" \
       DLP_SYSTEM_DATABASE_URL="$(url dlp_system "$1")" \
       "$server" -verify >"$out" 2>&1; then
    cat "$out"
    echo "restore-drill: -verify FAILED against $2" >&2
    exit 1
  fi
  cat "$out"
  grep -q "usable by this process" "$out" || { echo "restore-drill: the $2 report does not say the database is usable" >&2; exit 1; }
  if grep -q "FAILED" "$out"; then echo "restore-drill: the $2 report contains FAILED" >&2; exit 1; fi
  # Every check must have run or been skipped on purpose, never be missing.
  for check in "schema" "key manager" "deployment key" "sealed values" "object store" \
               "patch repository" "patch signing key" "email relay" "audit chain"; do
    grep -q "$check" "$out" || { echo "restore-drill: the $2 report has no '$check' line" >&2; exit 1; }
  done
}

echo "==> creating scratch databases ${src_db} and ${dst_db}"
psql -v ON_ERROR_STOP=1 -d postgres -qc "create database \"${src_db}\""
psql -v ON_ERROR_STOP=1 -d postgres -qc "create database \"${dst_db}\""

echo "==> bootstrapping roles and schema ownership in both"
for db in "$src_db" "$dst_db"; do
  psql -v ON_ERROR_STOP=1 -d "$db" -q \
    -v migrate_password="$role_pw" -v app_password="$role_pw" -v system_password="$role_pw" \
    -f deploy/bootstrap.sql >/dev/null
done

echo "==> -migrate on the source"
DLP_MIGRATE_DATABASE_URL="$(url dlp_migrate "$src_db")" "$server" -migrate

verify "$src_db" source

echo "==> dump the source and restore it into the second database"
pg_dump --format=custom --file="$work/drill.dump" "$src_db"
# --clean --if-exists tolerates objects that bootstrap.sql already created in
# the target. A non-zero exit here is reported but not fatal on its own: the
# verdict is whether -verify passes on the restored copy.
if ! pg_restore --clean --if-exists --dbname="$dst_db" "$work/drill.dump"; then
  echo "restore-drill: pg_restore reported errors (see above); -verify decides" >&2
fi

verify "$dst_db" restored

echo "restore-drill: OK (source and restored database both verified)"
