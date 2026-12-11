#!/usr/bin/env bash
#
# Point-in-time recovery drill (PRD 25, 28): proves the WAL archiving in
# deploy/pitr/ and scripts/pitr-restore.sh work, and MEASURES the RPO and RTO
# that docs/SLO.md states, failing when either is exceeded.
#
# With Docker, it:
#   1. starts a primary PostgreSQL with deploy/pitr/postgresql.pitr.conf's
#      archiving (archive-wal.sh to a file:// archive, archive_timeout 5 s),
#      bootstraps the DSS One roles and, when DSSONE_SERVER is built, migrates
#      the real schema into it;
#   2. takes a base backup, then writes timestamped marker rows: ten "good"
#      ones, a target time, then a "mistake" (more rows and a delete);
#   3. restores to the target time and requires exactly the good rows;
#   4. keeps writing, kills the primary without warning, restores to the
#      latest archived WAL, and measures
#        RPO = crash time - newest recovered commit
#        RTO = restore start - copy accepting writes (and -verify passing);
#   5. prints both, writes them to $DRILL_OUT/pitr.json, and fails if RPO
#      exceeds PITR_RPO_MAX (900 s, the 15 min SLO) or RTO exceeds
#      PITR_RTO_MAX (14400 s, the 4 h SLO).
#
# The drill's RTO is the restore of an almost empty database on one machine:
# a floor, not a production figure. docs/runbooks/pitr.md says how to scale
# it by database size.
set -euo pipefail
cd "$(dirname "$0")/.."

img="${PITR_IMAGE:-postgres:18}"
id="$$"
pw="drill-only-$(openssl rand -hex 8)"
role_pw="$(openssl rand -hex 16)"
rpo_max="${PITR_RPO_MAX:-900}"
rto_max="${PITR_RTO_MAX:-14400}"
server="${DSSONE_SERVER:-./dssone-server}"
out="${DRILL_OUT:-$(mktemp -d)}"
mkdir -p "$out"

primary="pitr_primary_$id"
vol_wal="pitr_wal_$id"
vol_base="pitr_base_$id"
containers=("$primary")
volumes=("$vol_wal" "$vol_base")

cleanup() {
  if [ "${DRILL_KEEP:-0}" = 1 ]; then
    echo "pitr-drill: DRILL_KEEP=1, leaving ${containers[*]} and ${volumes[*]}" >&2
    return
  fi
  for c in "${containers[@]}"; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  for v in "${volumes[@]}"; do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2f", b - a }'; }

psql_in() { # psql_in <container> <sql>
  docker exec -i "$1" psql -v ON_ERROR_STOP=1 -U postgres -d dlp -Atq -c "$2"
}

wait_ready() { # wait_ready <container>: accepting connections and out of recovery
  for _ in $(seq 1 240); do
    if docker exec "$1" pg_isready -U postgres -q 2>/dev/null &&
      [ "$(docker exec "$1" psql -U postgres -d dlp -Atqc 'select pg_is_in_recovery()' 2>/dev/null)" = "f" ]; then
      return 0
    fi
    sleep 0.5
  done
  echo "pitr-drill: $1 did not become ready" >&2
  docker logs --tail 50 "$1" >&2 || true
  return 1
}

host_port() { docker port "$1" 5432/tcp | head -1 | sed 's/.*://'; }

mounts=(
  -v "$PWD/deploy/pitr/archive-wal.sh:/usr/local/bin/archive-wal.sh:ro"
  -v "$PWD/deploy/pitr/restore-wal.sh:/usr/local/bin/restore-wal.sh:ro"
  -v "$PWD/scripts/pitr-restore.sh:/usr/local/bin/pitr-restore.sh:ro"
  -e DSSONE_WAL_ARCHIVE=file:///archive
)

echo "==> starting the primary with WAL archiving ($img)"
docker volume create "$vol_wal" >/dev/null
docker volume create "$vol_base" >/dev/null
docker run --rm -v "$vol_wal:/archive" -v "$vol_base:/base" "$img" chown postgres:postgres /archive /base
docker run -d --name "$primary" -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=dlp \
  -p 127.0.0.1::5432 -v "$vol_wal:/archive" -v "$vol_base:/base" "${mounts[@]}" "$img" \
  -c wal_level=replica -c archive_mode=on \
  -c "archive_command=/usr/local/bin/archive-wal.sh %p %f" -c archive_timeout=5 >/dev/null
wait_ready "$primary"

echo "==> bootstrapping roles"
docker exec -i "$primary" psql -v ON_ERROR_STOP=1 -U postgres -d dlp -q \
  -v migrate_password="$role_pw" -v app_password="$role_pw" -v system_password="$role_pw" \
  -f - <deploy/bootstrap.sql >/dev/null
port="$(host_port "$primary")"
url() { echo "postgres://$1:${role_pw}@127.0.0.1:$2/dlp?sslmode=disable"; }
have_server=0
if [ -x "$server" ]; then
  have_server=1
  export DLP_CA_KEK
  DLP_CA_KEK="$(openssl rand -base64 32)"
  echo "==> -migrate the real schema into the primary"
  DLP_MIGRATE_DATABASE_URL="$(url dlp_migrate "$port")" "$server" -migrate >"$out/migrate.log" 2>&1 ||
    { cat "$out/migrate.log"; exit 1; }
fi
psql_in "$primary" "create schema drill; create table drill.marker (n int primary key, at timestamptz not null default clock_timestamp())"

echo "==> base backup"
docker exec -u postgres "$primary" pg_basebackup -U postgres -D /base/b -Ft -z -X fetch
docker exec "$primary" ls /base/b

echo "==> ten good rows, the target time, then the mistake"
for n in $(seq 1 10); do psql_in "$primary" "insert into drill.marker (n) values ($n)"; sleep 0.2; done
target="$(psql_in "$primary" "select to_char(clock_timestamp() at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') || '+00'")"
sleep 1
for n in $(seq 11 15); do psql_in "$primary" "insert into drill.marker (n) values ($n)"; done
psql_in "$primary" "delete from drill.marker where n <= 5"
psql_in "$primary" "select pg_switch_wal()" >/dev/null

echo "==> writing until the crash"
crash_writes_until=$(( $(date +%s) + 12 ))
n=100
while [ "$(date +%s)" -lt "$crash_writes_until" ]; do
  psql_in "$primary" "insert into drill.marker (n) values ($n)"; n=$((n + 1)); sleep 0.25
done
last_written="$(psql_in "$primary" "select extract(epoch from max(at)) from drill.marker")"
docker kill "$primary" >/dev/null
crash_at="$(now)"
echo "    killed the primary; last committed write at epoch $last_written"

restore() { # restore <name> <pitr-restore args...>: prints the container name
  local name="$1"; shift
  local vol="pitr_data_${name}_$id"
  volumes+=("$vol")
  containers+=("pitr_${name}_$id")
  docker volume create "$vol" >/dev/null
  docker run --rm -v "$vol:/var/lib/postgresql/data" -v "$vol_base:/base:ro" -v "$vol_wal:/archive:ro" "${mounts[@]}" \
    "$img" bash -c "rmdir /var/lib/postgresql/data/lost+found 2>/dev/null; pitr-restore.sh -base /base/b -data /var/lib/postgresql/data $* >/dev/null && chown -R postgres:postgres /var/lib/postgresql/data"
  docker run -d --name "pitr_${name}_$id" -e PGDATA=/var/lib/postgresql/data -p 127.0.0.1::5432 -v "$vol:/var/lib/postgresql/data" -v "$vol_wal:/archive:ro" \
    "${mounts[@]}" "$img" >/dev/null
  wait_ready "pitr_${name}_$id"
}

echo "==> restore to the target time $target"
restore target -target "'$target'"
got="$(psql_in "pitr_target_$id" "select count(*) || ' ' || coalesce(max(n), 0) || ' ' || coalesce(min(n), 0) from drill.marker")"
if [ "$got" != "10 10 1" ]; then
  echo "pitr-drill: restoring to $target gave rows '$got' (count max min), want '10 10 1': the mistake or the good rows are wrong" >&2
  exit 1
fi
echo "    exactly the ten good rows: the mistake after the target was not replayed"

echo "==> restore to the latest archived WAL after the crash"
t_restore="$(now)"
restore latest -latest
t_ready="$(now)"
recovered="$(psql_in "pitr_latest_$id" "select extract(epoch from max(at)) from drill.marker")"
if [ "$have_server" = 1 ]; then
  lport="$(host_port "pitr_latest_$id")"
  DLP_DATABASE_URL="$(url dlp_app "$lport")" DLP_SYSTEM_DATABASE_URL="$(url dlp_system "$lport")" \
    "$server" -verify >"$out/pitr-verify.txt" 2>&1 || { cat "$out/pitr-verify.txt"; echo "pitr-drill: -verify failed on the recovered copy" >&2; exit 1; }
  grep -q "usable by this process" "$out/pitr-verify.txt" || { cat "$out/pitr-verify.txt"; exit 1; }
  echo "    -verify passes on the recovered copy"
fi
t_verified="$(now)"

rpo="$(awk -v c="$crash_at" -v r="$recovered" 'BEGIN { printf "%.2f", c - r }')"
lost="$(awk -v w="$last_written" -v r="$recovered" 'BEGIN { printf "%.2f", w - r }')"
rto="$(elapsed "$t_restore" "$t_verified")"
ready="$(elapsed "$t_restore" "$t_ready")"
cat >"$out/pitr.json" <<EOF
{"rpo_seconds": $rpo, "writes_lost_seconds": $lost, "rto_seconds": $rto, "restore_to_ready_seconds": $ready,
 "rpo_max_seconds": $rpo_max, "rto_max_seconds": $rto_max, "archive_timeout_seconds": 5, "target_time": "$target"}
EOF
echo
echo "PITR drill measured:"
echo "  RPO  ${rpo}s  (crash to newest recovered commit; SLO ${rpo_max}s; ${lost}s of writes lost)"
echo "  RTO  ${rto}s  (restore start to a verified, writable copy; SLO ${rto_max}s)"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### PITR drill"
    echo "| measure | value | SLO |"
    echo "|---|---|---|"
    echo "| RPO (crash to newest recovered commit) | ${rpo} s | ${rpo_max} s |"
    echo "| RTO (restore start to verified copy) | ${rto} s | ${rto_max} s |"
    echo "| Point-in-time restore | exact: 10 good rows, mistake not replayed | |"
  } >>"$GITHUB_STEP_SUMMARY"
fi
awk -v r="$rpo" -v m="$rpo_max" 'BEGIN { exit !(r <= m) }' || { echo "pitr-drill: RPO ${rpo}s exceeds ${rpo_max}s" >&2; exit 1; }
awk -v r="$rto" -v m="$rto_max" 'BEGIN { exit !(r <= m) }' || { echo "pitr-drill: RTO ${rto}s exceeds ${rto_max}s" >&2; exit 1; }
echo "pitr-drill: ok"
