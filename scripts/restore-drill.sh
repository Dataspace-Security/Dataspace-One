#!/usr/bin/env bash
#
# Restore drill: take a pg_dump of a source database, restore it into a fresh
# database, run `dssone-server -verify` against both, compare every table's row
# count, and check the audit hash chain on the copy. Fails unless all of it is
# clean. The manual steps are docs/runbooks/restore-drill.md; the wider
# procedure is docs/runbooks/backup-restore.md and docs/runbooks/dr-drill.md.
#
# Where the source comes from (DRILL_SOURCE):
#   fresh   (default) a scratch database, bootstrapped and migrated, no rows.
#           Proves the mechanics only; this is what CI runs.
#   seed    a scratch database filled by e2e/cmd/seed: a tenant, users,
#           policies, a bundle, devices, events, incidents and an audit chain.
#           Proves that real rows, sealed values and the chain survive.
#   <name>  any other value is the name of an EXISTING database on the same
#           server to dump. It is only read (pg_dump); it is never written to
#           and never dropped. You must supply the key that sealed it
#           (DLP_CA_KEK or DLP_CA_KEK_FILE).
#
# Every database this script creates is named drill_*_<pid> and dropped at
# exit (DRILL_KEEP=1 keeps them for inspection).
#
# Environment:
#   PGHOST, PGPORT, PGUSER, PGPASSWORD   a PostgreSQL SUPERUSER, used by psql,
#                                        pg_dump and pg_restore (the standard
#                                        libpq variables). PGPORT defaults to
#                                        5432.
#   DRILL_ROLE_PASSWORD                  password of the three application
#                                        roles. URL-safe characters only. If the
#                                        roles do not exist yet, bootstrap.sql
#                                        creates them with it; if they do, it
#                                        must be their existing password.
#                                        Default: random for "fresh"; for
#                                        "seed", the bootstrap default the seed
#                                        itself uses (storetest.RolePassword).
#   DSSONE_SERVER                        server binary. Default ./dssone-server
#   DRILL_SEED_BIN                       seed binary. Default: built with go.
#   DRILL_TAMPER_CHECK                   1 (default when the copy has audit
#                                        rows) edits one audit row in the
#                                        restored copy afterwards and requires
#                                        -verify to FAIL: proof the chain check
#                                        has teeth. 0 skips it.
#   DRILL_OUT                            directory for the evidence (verify
#                                        reports, row counts, timings).
#                                        Default: a temporary directory that is
#                                        removed at exit.
#   PG_DUMP, PG_RESTORE, PSQL            override the client commands (e.g. a
#                                        wrapper that runs them in a container).
#
# The key: DLP_CA_KEK or DLP_CA_KEK_FILE if set (required for an existing
# source); otherwise a random one that never leaves this process.
set -euo pipefail

cd "$(dirname "$0")/.."

: "${PGHOST:?set PGHOST (and PGUSER, PGPASSWORD) for a PostgreSQL superuser}"
: "${PGUSER:?set PGUSER}"
: "${PGPASSWORD:?set PGPASSWORD}"
export PGHOST PGUSER PGPASSWORD
export PGPORT="${PGPORT:-5432}"

PSQL="${PSQL:-psql}"
PG_DUMP="${PG_DUMP:-pg_dump}"
PG_RESTORE="${PG_RESTORE:-pg_restore}"

server="${DSSONE_SERVER:-./dssone-server}"
[ -x "$server" ] || { echo "restore-drill: $server is not an executable; build it first: go build -o dssone-server ./cmd/dssone-server" >&2; exit 2; }

source_mode="${DRILL_SOURCE:-fresh}"
suffix="$$"
dst_db="drill_dst_${suffix}"
case "$source_mode" in
  fresh | seed) src_db="drill_src_${suffix}"; own_src=1 ;;
  *)
    src_db="$source_mode"; own_src=0
    case "$src_db" in *[!A-Za-z0-9_-]*) echo "restore-drill: DRILL_SOURCE must be fresh, seed, or a plain database name" >&2; exit 2 ;; esac
    if [ -z "${DLP_CA_KEK:-}" ] && [ -z "${DLP_CA_KEK_FILE:-}" ] && [ -z "${DLP_KMS_ADDR:-}" ]; then
      echo "restore-drill: an existing source needs the key that sealed it (DLP_CA_KEK, DLP_CA_KEK_FILE or DLP_KMS_*)" >&2
      exit 2
    fi
    ;;
esac

if [ -n "${DRILL_ROLE_PASSWORD:-}" ]; then
  role_pw="$DRILL_ROLE_PASSWORD"
elif [ "$source_mode" = seed ]; then
  role_pw="change-me-in-production" # storetest.RolePassword: the seed bootstraps with it
else
  role_pw="$(openssl rand -hex 16)"
fi
case "$role_pw" in *[!A-Za-z0-9._~-]*) echo "restore-drill: DRILL_ROLE_PASSWORD must be URL-safe (letters, digits, . _ ~ -)" >&2; exit 2 ;; esac

keep_out=0
if [ -n "${DRILL_OUT:-}" ]; then
  out="$DRILL_OUT"; mkdir -p "$out"; keep_out=1
else
  out="$(mktemp -d)"
fi

cleanup() {
  if [ "${DRILL_KEEP:-0}" != 1 ]; then
    [ "$own_src" = 1 ] && "$PSQL" -v ON_ERROR_STOP=0 -d postgres -qc "drop database if exists \"${src_db}\"" >/dev/null 2>&1 || true
    "$PSQL" -v ON_ERROR_STOP=0 -d postgres -qc "drop database if exists \"${dst_db}\"" >/dev/null 2>&1 || true
  else
    echo "restore-drill: DRILL_KEEP=1, leaving ${dst_db}$([ "$own_src" = 1 ] && echo " and ${src_db}")" >&2
  fi
  rm -f "$out/drill.dump"
  [ "$keep_out" = 1 ] || rm -rf "$out"
}
trap cleanup EXIT

url() { # url <role> <database>; never printed: it carries a password
  echo "postgres://$1:${role_pw}@${PGHOST}:${PGPORT}/$2?sslmode=${PGSSLMODE:-disable}"
}

# The key never leaves this process's environment and is discarded at exit.
if [ -z "${DLP_CA_KEK:-}" ] && [ -z "${DLP_CA_KEK_FILE:-}" ] && [ -z "${DLP_KMS_ADDR:-}" ]; then
  export DLP_CA_KEK
  DLP_CA_KEK="$(openssl rand -base64 32)"
fi

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2f", b - a }'; }
t_start="$(now)"

# run_verify <database> <label>: run -verify, keep its report, print it.
# Returns -verify's own exit status; the caller decides what that means.
run_verify() {
  local rc=0
  DLP_DATABASE_URL="$(url dlp_app "$1")" \
  DLP_SYSTEM_DATABASE_URL="$(url dlp_system "$1")" \
    "$server" -verify >"$out/verify-$2.txt" 2>&1 || rc=$?
  cat "$out/verify-$2.txt"
  return "$rc"
}

verify() { # verify <database> <label>
  echo "==> -verify against $2"
  local report="$out/verify-$2.txt"
  if ! run_verify "$1" "$2"; then
    echo "restore-drill: -verify FAILED against $2" >&2
    exit 1
  fi
  grep -q "usable by this process" "$report" || { echo "restore-drill: the $2 report does not say the database is usable" >&2; exit 1; }
  if grep -q "FAILED" "$report"; then echo "restore-drill: the $2 report contains FAILED" >&2; exit 1; fi
  # Every check must have run or been skipped on purpose, never be missing.
  for check in "schema" "key manager" "deployment key" "sealed values" "object store" \
               "patch repository" "patch signing key" "email relay" "audit chain"; do
    grep -q "$check" "$report" || { echo "restore-drill: the $2 report has no '$check' line" >&2; exit 1; }
  done
  # The audit chain is never allowed to be skipped.
  grep -Eq '^ *ok +audit chain' "$report" || { echo "restore-drill: the $2 report's audit chain line is not ok" >&2; exit 1; }
}

# audit_rows <label>: the row count the audit chain line reports, 0 for none.
audit_rows() {
  sed -nE 's/.*audit chain +([0-9]+) row\(s\).*/\1/p' "$out/verify-$1.txt" | head -1 | grep . || echo 0
}

# row_counts <database> <file>: an exact count of every table, as the
# superuser (who is not subject to row-level security), sorted by name.
row_counts() {
  "$PSQL" -v ON_ERROR_STOP=1 -d "$1" -Atq -F ' ' -c "
    select n.nspname || '.' || c.relname,
           (xpath('/row/c/text()', query_to_xml(
              format('select count(*) as c from only %I.%I', n.nspname, c.relname),
              false, true, '')))[1]::text::bigint
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind = 'r'
      and n.nspname not in ('pg_catalog', 'information_schema')
      and n.nspname not like 'pg_toast%'
    order by 1" >"$2"
}

if [ "$own_src" = 1 ]; then
  echo "==> creating scratch databases ${src_db} and ${dst_db}"
  "$PSQL" -v ON_ERROR_STOP=1 -d postgres -qc "create database \"${src_db}\""
else
  echo "==> source is the existing database ${src_db} (read only); creating ${dst_db}"
  "$PSQL" -v ON_ERROR_STOP=1 -d "$src_db" -Atqc "select 1" >/dev/null
fi
"$PSQL" -v ON_ERROR_STOP=1 -d postgres -qc "create database \"${dst_db}\""

bootstrap() { # bootstrap <database>
  "$PSQL" -v ON_ERROR_STOP=1 -d "$1" -q \
    -v migrate_password="$role_pw" -v app_password="$role_pw" -v system_password="$role_pw" \
    -f deploy/bootstrap.sql >/dev/null
}

case "$source_mode" in
  fresh)
    echo "==> bootstrapping roles and schema ownership in the source"
    bootstrap "$src_db"
    echo "==> -migrate on the source"
    DLP_MIGRATE_DATABASE_URL="$(url dlp_migrate "$src_db")" "$server" -migrate
    ;;
  seed)
    seed_bin="${DRILL_SEED_BIN:-}"
    if [ -z "$seed_bin" ]; then
      seed_bin="$out/seed"
      echo "==> building e2e/cmd/seed"
      go build -o "$seed_bin" ./e2e/cmd/seed
    fi
    echo "==> bootstrapping, migrating and seeding the source (e2e/cmd/seed)"
    # The seed bootstraps and migrates through storetest, as the superuser,
    # and seals its signing key under the same DLP_CA_KEK -verify will use.
    DLP_E2E_DATABASE_URL="postgres://${PGUSER}:${PGPASSWORD}@${PGHOST}:${PGPORT}/${src_db}?sslmode=${PGSSLMODE:-disable}" \
      "$seed_bin" >"$out/seed.json"
    echo "seed: $(tr -d '\n ' <"$out/seed.json" | cut -c1-200)"
    ;;
esac

t_verify_src="$(now)"
verify "$src_db" source
row_counts "$src_db" "$out/rows-source.txt"

echo "==> pg_dump the source"
t_dump="$(now)"
"$PG_DUMP" --format=custom --dbname="$src_db" >"$out/drill.dump"
dump_bytes="$(wc -c <"$out/drill.dump" | tr -d ' ')"
t_dump_done="$(now)"

echo "==> bootstrap the target and pg_restore into it"
bootstrap "$dst_db"
# --clean --if-exists tolerates objects that bootstrap.sql already created in
# the target. A non-zero exit here is reported but not fatal on its own: the
# verdict is -verify and the row counts on the restored copy.
if ! "$PG_RESTORE" --clean --if-exists --dbname="$dst_db" <"$out/drill.dump" 2>"$out/pg_restore.log"; then
  echo "restore-drill: pg_restore reported errors (see below); -verify and the row counts decide" >&2
  grep -v '^$' "$out/pg_restore.log" | head -20 >&2 || true
fi
t_restore_done="$(now)"

verify "$dst_db" restored
t_verify_done="$(now)"

echo "==> comparing row counts"
row_counts "$dst_db" "$out/rows-restored.txt"
tables="$(wc -l <"$out/rows-source.txt" | tr -d ' ')"
total="$(awk '{ s += $2 } END { print s + 0 }' "$out/rows-source.txt")"
if ! diff -u "$out/rows-source.txt" "$out/rows-restored.txt" >"$out/rows.diff"; then
  cat "$out/rows.diff"
  echo "restore-drill: row counts differ between the source and the restored copy" >&2
  exit 1
fi
echo "row counts: ${tables} tables, ${total} rows, identical"

src_audit="$(audit_rows source)"
dst_audit="$(audit_rows restored)"
table_audit="$(awk '$1 == "public.audit_log" { print $2 }' "$out/rows-restored.txt")"
echo "audit chain: ${src_audit} row(s) verified on the source, ${dst_audit} on the copy, ${table_audit:-0} in audit_log"
if [ "$src_audit" != "$dst_audit" ] || [ "$dst_audit" != "${table_audit:-0}" ]; then
  echo "restore-drill: the audit chain did not cover every audit_log row on both sides" >&2
  exit 1
fi
if [ "$source_mode" = seed ] && { [ "$total" -eq 0 ] || [ "$dst_audit" -eq 0 ]; }; then
  echo "restore-drill: a seeded source produced no rows or no audit chain; the drill proved nothing" >&2
  exit 1
fi

# Negative control: the chain check must notice a changed row. Done on the
# scratch copy only, after every positive check, with triggers disabled for
# this one session (the append-only guard would otherwise refuse the edit).
if [ "${DRILL_TAMPER_CHECK:-1}" = 1 ] && [ "$dst_audit" -gt 0 ]; then
  echo "==> negative control: alter one audit row in ${dst_db} and require -verify to fail"
  "$PSQL" -v ON_ERROR_STOP=1 -d "$dst_db" -q -c "
    set session_replication_role = replica;
    update audit_log set action = action || '.tampered'
    where id = (select id from audit_log order by occurred_at desc, seq desc limit 1);" >/dev/null
  if run_verify "$dst_db" tampered >/dev/null; then
    cat "$out/verify-tampered.txt"
    echo "restore-drill: -verify passed on a tampered audit chain" >&2
    exit 1
  fi
  grep -Eq 'FAILED +audit chain' "$out/verify-tampered.txt" || {
    cat "$out/verify-tampered.txt"
    echo "restore-drill: -verify failed on the tampered copy, but not on the audit chain" >&2
    exit 1
  }
  echo "negative control: -verify caught the edit ($(grep -E 'FAILED +audit chain' "$out/verify-tampered.txt" | sed -E 's/ +/ /g' | cut -c1-120))"
fi

{
  echo "source:            ${source_mode}$([ "$own_src" = 0 ] && echo " (existing database)")"
  echo "tables:            ${tables}"
  echo "rows:              ${total}"
  echo "audit rows:        ${dst_audit}"
  echo "dump size:         ${dump_bytes} bytes"
  echo "verify source:     $(elapsed "$t_verify_src" "$t_dump") s"
  echo "pg_dump:           $(elapsed "$t_dump" "$t_dump_done") s"
  echo "bootstrap+restore: $(elapsed "$t_dump_done" "$t_restore_done") s"
  echo "verify restored:   $(elapsed "$t_restore_done" "$t_verify_done") s"
  echo "total wall clock:  $(elapsed "$t_start" "$(now)") s"
} | tee "$out/summary.txt"

echo "restore-drill: OK (dump restored, row counts identical, -verify clean on both, audit chain verified)"
