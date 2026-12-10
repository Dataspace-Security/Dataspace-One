#!/bin/sh
# restore-wal.sh <file> <path>: PostgreSQL restore_command (PRD 25, 28).
#
# Fetches one archived WAL segment back from DSSONE_WAL_ARCHIVE. A missing
# segment exits non-zero, which is how recovery learns it has reached the end
# of the archive -- so "not found" must not be reported as success.
set -eu

name="$1"
dst="$2"
src="${DSSONE_WAL_ARCHIVE:?set DSSONE_WAL_ARCHIVE}"

case "$src" in
  file://*)
    [ -f "${src#file://}/$name" ] || exit 1
    cp "${src#file://}/$name" "$dst"
    ;;
  s3://*)
    endpoint=""
    [ -n "${DSSONE_WAL_S3_ENDPOINT:-}" ] && endpoint="--endpoint-url $DSSONE_WAL_S3_ENDPOINT"
    # shellcheck disable=SC2086
    aws $endpoint s3 cp --only-show-errors "$src/$name" "$dst"
    ;;
  gs://*)
    gsutil -q cp "$src/$name" "$dst"
    ;;
  *)
    exit 1
    ;;
esac
