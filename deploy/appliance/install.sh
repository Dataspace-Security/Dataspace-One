#!/usr/bin/env bash
#
# Install the DSS One appliance on this VM (docs/deploy/SIZING.md, small row).
#
#   sudo deploy/appliance/install.sh --domain dss.bank.example --tag 2026.12.2 \
#        [--admin-email owner@bank.example] [--wal-archive s3://bucket/dssone-wal]
#
# Idempotent: secrets already generated are kept, so re-running it after an
# edit (or to upgrade, with a new --tag) never rotates a key out from under
# the database. Upgrades proper go through `dssonectl upgrade` (the backup
# first); this script only re-renders the files and restarts.
set -euo pipefail
cd "$(dirname "$0")/../.."

domain="" tag="" admin="" wal=""
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) domain="$2"; shift 2 ;;
    --tag) tag="$2"; shift 2 ;;
    --admin-email) admin="$2"; shift 2 ;;
    --wal-archive) wal="$2"; shift 2 ;;
    *) echo "install: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$domain" ] && [ -n "$tag" ] || { echo "install: --domain and --tag are required" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "install: run as root" >&2; exit 2; }
command -v docker >/dev/null || { echo "install: docker is not installed (cloud-init.yaml installs it)" >&2; exit 1; }

root=/opt/dssone
install -d -m 755 "$root" "$root/pitr"
install -d -m 700 "$root/secrets"
install -d -m 700 -o 999 -g 999 /var/lib/dssone/wal-archive /var/lib/dssone/basebackup
install -d -m 700 -o 65532 -g 65532 /var/lib/dssone/backups

install -m 644 deploy/appliance/compose.yml "$root/compose.yml"
install -m 755 deploy/appliance/initdb-bootstrap.sh "$root/initdb-bootstrap.sh"
install -m 644 deploy/bootstrap.sql "$root/bootstrap.sql"
install -m 755 deploy/pitr/archive-wal.sh deploy/pitr/restore-wal.sh "$root/pitr/"
install -m 755 scripts/pitr-restore.sh "$root/pitr-restore.sh"
cat >"$root/Caddyfile" <<'EOF'
{$DOMAIN} {
	encode zstd gzip
	reverse_proxy server:8080
}
EOF

secret() { # secret <file> <generator...>: create once, never overwrite
  local f="$root/secrets/$1"; shift
  [ -s "$f" ] || { "$@" >"$f"; chmod 600 "$f"; }
}
secret pg_superuser openssl rand -hex 24
secret pg_migrate openssl rand -hex 24
secret pg_app openssl rand -hex 24
secret pg_system openssl rand -hex 24
secret ca_kek openssl rand -base64 32
if [ ! -s "$root/secrets/agent_cert.pem" ]; then
  # A pilot certificate. Replace both files with a pair from your CA before
  # enrolling a real fleet (deploy/production/agent-certs.sh csr <host>).
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
    -subj "/CN=$domain" -addext "subjectAltName=DNS:$domain" \
    -keyout "$root/secrets/agent_key.pem" -out "$root/secrets/agent_cert.pem" 2>/dev/null
  chmod 600 "$root/secrets/agent_key.pem"
fi
chown 65532:65532 "$root/secrets/ca_kek" "$root/secrets/agent_key.pem" "$root/secrets/agent_cert.pem"

pg() { echo "postgres://$1:$(cat "$root/secrets/$2")@postgres:5432/dlp?sslmode=disable"; }
umask 077
{
  echo "DLP_DATABASE_URL=$(pg dlp_app pg_app)"
  echo "DLP_SYSTEM_DATABASE_URL=$(pg dlp_system pg_system)"
  [ -n "$admin" ] && echo "DLP_SETUP_ADMIN_EMAIL=$admin"
} >"$root/secrets/server.env"
echo "DLP_MIGRATE_DATABASE_URL=$(pg dlp_migrate pg_migrate)" >"$root/secrets/migrate.env"
{
  echo "TAG=$tag"
  echo "DOMAIN=$domain"
  echo "DLP_BASE_URL=https://$domain"
  echo "DLP_AGENT_URL=https://$domain:8443"
  [ -n "$wal" ] && echo "DSSONE_WAL_ARCHIVE=$wal"
} >"$root/.env"
umask 022

# Nightly base backup at 01:30 (the WAL archive replays forward from it),
# keeping seven; scripts/pitr-restore.sh restores from any of them.
cat >/etc/systemd/system/dssone-basebackup.service <<EOF
[Unit]
Description=DSS One PostgreSQL base backup
[Service]
Type=oneshot
WorkingDirectory=$root
ExecStart=/bin/sh -c 'd=/basebackup/\$(date -u +%%Y%%m%%dT%%H%%M%%SZ) && docker compose exec -T -u postgres postgres pg_basebackup -U postgres -D "\$d" -Ft -z -X fetch'
ExecStartPost=/bin/sh -c 'ls -1d /var/lib/dssone/basebackup/*/ 2>/dev/null | sort | head -n -7 | xargs -r rm -rf'
EOF
cat >/etc/systemd/system/dssone-basebackup.timer <<'EOF'
[Unit]
Description=Nightly DSS One base backup
[Timer]
OnCalendar=*-*-* 01:30:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now dssone-basebackup.timer

cd "$root"
docker compose pull
docker compose up -d
echo
echo "DSS One is starting at https://$domain (agents: https://$domain:8443)."
echo "Secrets are in $root/secrets (0600). Copy ca_kek somewhere safe now: without it nothing sealed can be read."
echo "Base backups: nightly into /var/lib/dssone/basebackup; WAL: ${wal:-/var/lib/dssone/wal-archive (mount a second disk there)}."
