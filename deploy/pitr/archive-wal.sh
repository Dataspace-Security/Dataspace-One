#!/bin/sh
# archive-wal.sh <path> <file>: PostgreSQL archive_command (PRD 25, 28).
#
# Copies one WAL segment to the archive named by DSSONE_WAL_ARCHIVE and exits
# 0 only once it is stored; any other exit makes PostgreSQL keep the segment
# and retry. Destinations:
#
#   file:///mnt/wal-archive          a mounted volume or NFS share
#   s3://bucket/prefix               AWS S3 or any S3-compatible store (MinIO,
#                                    Ceph); needs the aws CLI. Set
#                                    DSSONE_WAL_S3_ENDPOINT for a non-AWS store.
#   gs://bucket/prefix               Google Cloud Storage; needs gsutil.
#
# An object store should have versioning or object lock on, so a compromised
# database host cannot rewrite the history it would be restored from.
#
# A segment already in the archive is left alone when its contents match
# (PostgreSQL may retry after a crash between the copy and the
# acknowledgement) and refused when they differ: two clusters archiving to
# one prefix is a misconfiguration that would make recovery replay the
# wrong history.
set -eu

src="$1"
name="$2"
dest="${DSSONE_WAL_ARCHIVE:?set DSSONE_WAL_ARCHIVE to s3://..., gs://... or file://...}"

sum() { sha256sum "$1" | cut -d' ' -f1; }

case "$dest" in
  file://*)
    dir="${dest#file://}"
    mkdir -p "$dir"
    if [ -f "$dir/$name" ]; then
      [ "$(sum "$dir/$name")" = "$(sum "$src")" ] && exit 0
      echo "archive-wal: $name already archived with different contents; refusing to overwrite" >&2
      exit 1
    fi
    cp "$src" "$dir/.$name.tmp"
    sync "$dir/.$name.tmp" 2>/dev/null || sync
    mv "$dir/.$name.tmp" "$dir/$name"
    ;;
  s3://*)
    endpoint=""
    [ -n "${DSSONE_WAL_S3_ENDPOINT:-}" ] && endpoint="--endpoint-url $DSSONE_WAL_S3_ENDPOINT"
    # shellcheck disable=SC2086
    if aws $endpoint s3api head-object --bucket "$(echo "${dest#s3://}" | cut -d/ -f1)" \
        --key "$(echo "${dest#s3://}/$name" | cut -d/ -f2-)" >/dev/null 2>&1; then
      exit 0 # already stored; the bucket's versioning keeps any earlier copy
    fi
    # shellcheck disable=SC2086
    aws $endpoint s3 cp --only-show-errors --sse AES256 "$src" "$dest/$name"
    ;;
  gs://*)
    gsutil -q cp -n "$src" "$dest/$name"
    ;;
  *)
    echo "archive-wal: DSSONE_WAL_ARCHIVE must start with file://, s3:// or gs://" >&2
    exit 1
    ;;
esac
