#!/usr/bin/env bash
#
# Restore a PostgreSQL base backup and replay archived WAL to a point in time
# (PRD 25, 28). Prepares the data directory; starting PostgreSQL on it is
# the operator's (or the drill's) next step, because how PostgreSQL is run --
# systemd, a container, a managed host -- differs per site.
#
#   scripts/pitr-restore.sh -base DIR -data DIR [-target TIME | -latest] [-pause]
#
#   -base DIR     a pg_basebackup -Ft directory (base.tar[.gz], pg_wal.tar[.gz])
#   -data DIR     an EMPTY directory to restore into; it becomes PGDATA
#   -target TIME  recover up to and including this moment, e.g.
#                 "2026-12-10 14:01:00+05:30"; the first transaction after it
#                 is not applied. Pick a time just BEFORE the mistake.
#   -latest       replay every archived segment (after losing the primary)
#   -pause        stop at the target read-only instead of promoting, so the
#                 data can be checked first; `select pg_wal_replay_resume()`
#                 then promotes it
#
# The archive is DSSONE_WAL_ARCHIVE (see deploy/pitr/), read with
# deploy/pitr/restore-wal.sh, which must be on the PostgreSQL host at
# /usr/local/bin/restore-wal.sh (override with RESTORE_WAL).
#
# The full procedure, including pointing the console at the restored copy and
# what to check before you do, is docs/runbooks/pitr.md.
set -euo pipefail

base="" data="" target="" latest=0 pause=0
while [ $# -gt 0 ]; do
  case "$1" in
    -base) base="$2"; shift 2 ;;
    -data) data="$2"; shift 2 ;;
    -target) target="$2"; shift 2 ;;
    -latest) latest=1; shift ;;
    -pause) pause=1; shift ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) echo "pitr-restore: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$base" ] && [ -n "$data" ] || { echo "pitr-restore: -base and -data are required" >&2; exit 2; }
if [ -z "$target" ] && [ "$latest" = 0 ]; then
  echo "pitr-restore: give -target TIME or -latest" >&2; exit 2
fi
if [ -n "$target" ] && [ "$latest" = 1 ]; then
  echo "pitr-restore: -target and -latest are exclusive" >&2; exit 2
fi
: "${DSSONE_WAL_ARCHIVE:?set DSSONE_WAL_ARCHIVE to the archive the primary wrote}"
restore_wal="${RESTORE_WAL:-/usr/local/bin/restore-wal.sh}"

mkdir -p "$data"
if [ -n "$(ls -A "$data" 2>/dev/null)" ]; then
  echo "pitr-restore: $data is not empty; restore into a new directory, never over the damaged one" >&2
  exit 1
fi

extract() { # extract <archive> <dir>
  case "$1" in
    *.gz) tar -xzf "$1" -C "$2" ;;
    *) tar -xf "$1" -C "$2" ;;
  esac
}
base_tar="$(ls "$base"/base.tar* 2>/dev/null | head -1 || true)"
[ -n "$base_tar" ] || { echo "pitr-restore: no base.tar[.gz] in $base" >&2; exit 1; }
echo "==> extracting $base_tar"
extract "$base_tar" "$data"
mkdir -p "$data/pg_wal"
wal_tar="$(ls "$base"/pg_wal.tar* 2>/dev/null | head -1 || true)"
if [ -n "$wal_tar" ]; then
  extract "$wal_tar" "$data/pg_wal"
fi

# Recovery settings go in postgresql.auto.conf, which PostgreSQL reads last,
# and recovery.signal tells it to recover from the archive rather than start.
{
  echo ""
  echo "# Written by scripts/pitr-restore.sh at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "restore_command = '$restore_wal %f %p'"
  echo "archive_mode = off"
  if [ -n "$target" ]; then
    echo "recovery_target_time = '$target'"
    echo "recovery_target_inclusive = true"
  fi
  echo "recovery_target_timeline = 'latest'"
  if [ "$pause" = 1 ]; then
    echo "recovery_target_action = 'pause'"
  else
    echo "recovery_target_action = 'promote'"
  fi
} >>"$data/postgresql.auto.conf"
touch "$data/recovery.signal"
chmod 700 "$data"

echo "==> $data is ready. Start PostgreSQL on it; it replays WAL from $DSSONE_WAL_ARCHIVE"
if [ -n "$target" ]; then
  echo "    up to $target and then $( [ "$pause" = 1 ] && echo "pauses read-only" || echo "promotes" )."
else
  echo "    to the last archived segment and then promotes."
fi
echo "    archive_mode is off on the copy: turn it back on (with a NEW archive prefix) once it is the primary."
