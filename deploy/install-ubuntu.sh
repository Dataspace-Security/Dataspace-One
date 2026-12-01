#!/bin/bash
# install-ubuntu.sh — DSS ONE installer for Ubuntu 22.04 / 24.04
#
# Subcommands:
#   install   Provision the system, create users, install dependencies,
#             initialise the database, write systemd units, apply nftables
#             egress lock, register mDNS, configure TLS and start services.
#   upgrade   Stop services, back up configuration, re-run install, restart.
#   status    Show service status, database connectivity and version.
#   uninstall Stop services, remove systemd units; keep data and configuration.
#   purge     Full removal including data (with confirmation).
#
# Usage:
#   sudo ./install-ubuntu.sh install
#   sudo ./install-ubuntu.sh upgrade
#   sudo ./install-ubuntu.sh status
#   sudo ./install-ubuntu.sh uninstall
#   sudo ./install-ubuntu.sh purge
set -euo pipefail

# ---------------------------------------------------------------------------
# Configurable values — change these to match your environment
# ---------------------------------------------------------------------------
DSSONE_SYSTEM_USER="dssone"
DSSONE_SYSTEM_GROUP="dssone"
DSSONE_ACQ_USER="dssone-acq"
DSSONE_ACQ_GROUP="dssone-acq"
DSSONE_INSTALL_DIR="/opt/dssone"
DSSONE_CONF_DIR="/etc/dssone"
DSSONE_SSL_DIR="/etc/dssone/ssl"
DSSONE_DATA_DIR="/opt/dssone/data"
DSSONE_LOGS_DIR="/opt/dssone/logs"
DSSONE_BIN_DIR="/opt/dssone/bin"
DSSONE_RUN_DIR="/opt/dssone/run"
DSSONE_NFT_DIR="/etc/nftables.d"
DSSONE_NFT_FILE="${DSSONE_NFT_DIR}/dssone.nft"
DSSONE_SERVICE_NAME="dssone-server"
DSSONE_AGENT_SERVICE_NAME="dssone-agent-listener"
DSSONE_MDNS_DIR="/etc/avahi/aii.d"
DSSONE_MDNS_FILE="${DSSONE_MDNS_DIR}/dssone.service"
DSSONE_CONF_FILE="${DSSONE_CONF_DIR}/dssone.conf"
DSSONE_DB_NAME="dssone"
DSSONE_DB_USER="dssone"
DSSONE_DB_PASS="changeme"
DSSONE_LISTEN_PORT=8443
DSSONE_AGENT_LISTEN_PORT=8444
DSSONE_MDNS_PORT=8443
DSSONE_MDNS_SERVICE_TYPE="_dssone-console._tcp"
DSSONE_HSTS_MAX_AGE=31536000
DSSONE_EDITION="private"
DSSONE_REQUIRED_UBUNTU_VERSIONS="22.04 24.04"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log()  { echo "[install-ubuntu] $(date '+%Y-%m-%d %H:%M:%S') $*"; }
fail() { log "FATAL: $*"; exit 1; }

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        fail "this script must be run as root (sudo)"
    fi
}

check_os() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        local version="${VERSION_ID:-}"
        local ok=false
        for v in ${DSSONE_REQUIRED_UBUNTU_VERSIONS}; do
            if [[ "${version}" == "${v}" ]]; then
                ok=true
                break
            fi
        done
        if [[ "${ok}" != "true" ]]; then
            fail "Ubuntu ${version} is not supported; supported: ${DSSONE_REQUIRED_UBUNTU_VERSIONS}"
        fi
        log "detected Ubuntu ${version}"
    else
        fail "cannot determine OS version (/etc/os-release not found)"
    fi
}

package_installed() {
    dpkg -s "$1" >/dev/null 2>&1
}

service_running() {
    systemctl is-active --quiet "$1" 2>/dev/null
}

service_enabled() {
    systemctl is-enabled --quiet "$1" 2>/dev/null
}

user_exists() {
    id "$1" >/dev/null 2>&1
}

group_exists() {
    getent group "$1" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Subcommand: install
# ---------------------------------------------------------------------------
do_install() {
    require_root
    check_os

    log "--- starting DSS ONE installation ---"

    # ---- Create system users ----
    log "creating system user: ${DSSONE_SYSTEM_USER}"
    if ! user_exists "${DSSONE_SYSTEM_USER}"; then
        useradd --system --no-create-home --shell /usr/sbin/nologin \
            --gid "${DSSONE_SYSTEM_GROUP}" "${DSSONE_SYSTEM_USER}" 2>/dev/null || \
        useradd --system --no-create-home --shell /usr/sbin/nologin \
            "${DSSONE_SYSTEM_USER}"
    fi

    log "creating system group: ${DSSONE_SYSTEM_GROUP}"
    if ! group_exists "${DSSONE_SYSTEM_GROUP}"; then
        groupadd --system "${DSSONE_SYSTEM_GROUP}" 2>/dev/null || true
    fi

    log "creating system user: ${DSSONE_ACQ_USER}"
    if ! user_exists "${DSSONE_ACQ_USER}"; then
        useradd --system --no-create-home --shell /usr/sbin/nologin \
            --gid "${DSSONE_ACQ_GROUP}" "${DSSONE_ACQ_USER}" 2>/dev/null || \
        useradd --system --no-create-home --shell /usr/sbin/nologin \
            "${DSSONE_ACQ_USER}"
    fi

    log "creating system group: ${DSSONE_ACQ_GROUP}"
    if ! group_exists "${DSSONE_ACQ_GROUP}"; then
        groupadd --system "${DSSONE_ACQ_GROUP}" 2>/dev/null || true
    fi

    # Resolve UID/GID for nftables rules (needs numeric IDs)
    DSSONE_ACQ_UID="$(id -u "${DSSONE_ACQ_USER}")"
    DSSONE_ACQ_GID="$(id -g "${DSSONE_ACQ_GROUP}")"

    # ---- Create directory tree ----
    log "creating directory tree under ${DSSONE_INSTALL_DIR}"
    mkdir -p "${DSSONE_BIN_DIR}" "${DSSONE_CONF_DIR}" "${DSSONE_DATA_DIR}" \
             "${DSSONE_LOGS_DIR}" "${DSSONE_RUN_DIR}" "${DSSONE_SSL_DIR}"
    chown -R "${DSSONE_SYSTEM_USER}:${DSSONE_SYSTEM_GROUP}" "${DSSONE_INSTALL_DIR}"
    chown -R "root:${DSSONE_SYSTEM_GROUP}" "${DSSONE_CONF_DIR}"
    chmod 750 "${DSSONE_CONF_DIR}" "${DSSONE_SSL_DIR}"

    # ---- Install dependencies ----
    log "installing dependencies"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq \
        postgresql postgresql-contrib \
        nftables \
        avahi-daemon \
        certbot \
        systemd-resolved \
        ca-certificates \
    || fail "apt-get install failed"

    # ---- Initialise PostgreSQL database ----
    log "initialising PostgreSQL database"
    # Ensure PostgreSQL is running
    if ! pg_isready -q 2>/dev/null; then
        systemctl start postgresql || true
    fi

    # Create the dssone role and database using /tmp/psqlshim
    PGPASS_FILE="$(mktemp)"
    echo "localhost:5432:${DSSONE_DB_NAME}:${DSSONE_DB_USER}:${DSSONE_DB_PASS}" > "${PGPASS_FILE}"
    chmod 600 "${PGPASS_FILE}"
    export PGPASSFILE="${PGPASS_FILE}"

    su - postgres -c "psql -v ON_ERROR_STOP=1 -c \
        \"DO \$\$BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='${DSSONE_DB_USER}') \
        THEN CREATE ROLE ${DSSONE_DB_USER} WITH LOGIN PASSWORD '${DSSONE_DB_PASS}'; \
        END IF; END\$\$;\"" || fail "create dssone role"

    su - postgres -c "psql -v ON_ERROR_STOP=1 -c \
        \"SELECT 'CREATE DATABASE ${DSSONE_DB_NAME} OWNER ${DSSONE_DB_USER}' \
        WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${DSSONE_DB_NAME}')\\gexec\"" || \
        fail "create dssone database"

    rm -f "${PGPASS_FILE}"

    # ---- Write systemd units ----
    log "writing systemd units"

    cat > /etc/systemd/system/${DSSONE_SERVICE_NAME}.service <<'SERVICE_EOF'
[Unit]
Description=DSS ONE Server (API + console)
After=network-online.target postgresql.service
Wants=network-online.target
Requires=postgresql.service

[Service]
Type=notify
User=dssone
Group=dssone
WorkingDirectory=/opt/dssone
ExecStart=/opt/dssone/bin/dssone-server -role api -tenancy single -base-url https://localhost:8443
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

EnvironmentFile=-/etc/dssone/dssone.conf

[Install]
WantedBy=multi-user.target
SERVICE_EOF

    cat > /etc/systemd/system/${DSSONE_AGENT_SERVICE_NAME}.service <<'AGENT_EOF'
[Unit]
Description=DSS ONE Agent Listener (mTLS ingest)
After=network-online.target ${DSSONE_SERVICE_NAME}.service
Wants=network-online.target

[Service]
Type=notify
User=dssone
Group=dssone
WorkingDirectory=/opt/dssone
ExecStart=/opt/dssone/bin/dssone-server -role ingest -agent-addr :${DSSONE_AGENT_LISTEN_PORT}
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

EnvironmentFile=-/etc/dssone/dssone.conf

[Install]
WantedBy=multi-user.target
AGENT_EOF

    systemctl daemon-reload

    # ---- Write configuration file ----
    log "writing configuration file: ${DSSONE_CONF_FILE}"
    # Obtain machine-id suffix for hostname-based identifiers
    MACHINE_ID_SUFFIX="$(cat /etc/machine-id | tail -c 5)"

    cat > "${DSSONE_CONF_FILE}" <<CONF_EOF
# DSS ONE configuration
# Managed by install-ubuntu.sh. Edit with care.

# Database
DB_HOST=localhost
DB_PORT=5432
DB_NAME=${DSSONE_DB_NAME}
DB_USER=${DSSONE_DB_USER}
DB_PASS=${DSSONE_DB_PASS}

# Paths
PATHS_BIN=${DSSONE_BIN_DIR}
PATHS_CONF=${DSSONE_CONF_DIR}
PATHS_DATA=${DSSONE_DATA_DIR}
PATHS_LOGS=${DSSONE_LOGS_DIR}
PATHS_RUN=${DSSONE_RUN_DIR}

# Edition and security
EDITION=${DSSONE_EDITION}
HSTS_MAX_AGE=${DSSONE_HSTS_MAX_AGE}
CONF_EOF

    chown "root:${DSSONE_SYSTEM_GROUP}" "${DSSONE_CONF_FILE}"
    chmod 640 "${DSSONE_CONF_FILE}"

    # ---- Placeholder binary ----
    log "staging binary placeholder (copy dssone-server to ${DSSONE_BIN_DIR}/)"
    if [[ ! -f "${DSSONE_BIN_DIR}/dssone-server" ]]; then
        cat > "${DSSONE_BIN_DIR}/dssone-server" <<'BIN_EOF'
#!/bin/sh
# PLACEHOLDER: copy the real dssone-server binary here.
echo "dssone-server binary not staged. Copy it to /opt/dssone/bin/dssone-server and restart."
exit 1
BIN_EOF
        chmod +x "${DSSONE_BIN_DIR}/dssone-server"
    fi
    chown "${DSSONE_SYSTEM_USER}:${DSSONE_SYSTEM_GROUP}" "${DSSONE_BIN_DIR}/dssone-server"

    # ---- G-111: nftables egress lock ----
    log "applying nftables egress lock (G-111)"
    systemctl enable --now nftables 2>/dev/null || true

    mkdir -p "${DSSONE_NFT_DIR}"

    cat > "${DSSONE_NFT_FILE}" <<NFT_EOF
#!/usr/sbin/nft -f
# DSS ONE egress lock — only the acquisition account opens new outbound
# connections. Inbound, including SSH, is left to the host firewall.
# Managed by install-ubuntu.sh

table inet dssone {
    chain output {
        type filter hook output priority -100; policy accept;

        # Always allow loopback
        oif "lo" accept

        # Allow established/related connections
        ct state established,related accept

        # Allow DNS to systemd-resolved (UDP 53)
        udp dport 53 ip daddr 127.0.0.53 accept
        tcp dport 53 ip daddr 127.0.0.53 accept

        # Allow NTP for time sync (UDP 123)
        udp dport 123 accept

        # SSH must stay reachable. This chain is output, so a reply to an
        # inbound SSH session is established,related above. Do not add an
        # input chain here: dropping new inbound connections locks out SSH.

        # Allow only dssone-acq UID/GID outbound to internet
        meta uid ${DSSONE_ACQ_UID} accept
        meta gid ${DSSONE_ACQ_GID} accept

        # Drop everything else outbound
        drop
    }
}
NFT_EOF

    chmod 600 "${DSSONE_NFT_FILE}"
    # Include the file from the main nftables config if not already included
    if [[ -f /etc/nftables.conf ]] && ! grep -q "dssone.nft" /etc/nftables.conf 2>/dev/null; then
        echo "include \"${DSSONE_NFT_FILE}\"" >> /etc/nftables.conf
    fi
    # delete is a no-op the first time. The file itself must not flush a
    # missing table, or nftables refuses the whole file and a boot include
    # can take the host firewall down with it.
    nft delete table inet dssone 2>/dev/null || true
    nft -f "${DSSONE_NFT_FILE}" || log "WARN: nft -f returned non-zero"

    # ---- G-112: mDNS / Avahi ----
    log "registering mDNS service (G-112)"
    mkdir -p "${DSSONE_MDNS_DIR}"

    cat > "${DSSONE_MDNS_FILE}" <<MDNS_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name>DSS ONE Console</name>
  <service>
    <type>${DSSONE_MDNS_SERVICE_TYPE}</type>
    <port>${DSSONE_MDNS_PORT}</port>
    <txt-record>version=dev</txt-record>
    <txt-record>edition=${DSSONE_EDITION}</txt-record>
    <host-name>dssone-${MACHINE_ID_SUFFIX}.local</host-name>
  </service>
</service-group>
MDNS_EOF

    systemctl enable --now avahi-daemon 2>/dev/null || true

    # ---- G-113 / G-59: TLS certificate (supports DNS or IP SANs) ----
    log "checking TLS certificate (G-113 / G-59)"
    if [[ -f "${DSSONE_SSL_DIR}/server.crt" ]] && [[ -f "${DSSONE_SSL_DIR}/server.key" ]]; then
        log "TLS certificates already present at ${DSSONE_SSL_DIR}/"
    elif command -v openssl >/dev/null 2>&1 && [[ -n "${DSSONE_PUBLIC_IP:-}" ]]; then
        log "generating self-signed TLS certificate with IP SAN (${DSSONE_PUBLIC_IP}) at ${DSSONE_SSL_DIR}/"
        mkdir -p "${DSSONE_SSL_DIR}"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
            -keyout "${DSSONE_SSL_DIR}/server.key" -out "${DSSONE_SSL_DIR}/server.crt" \
            -subj "/CN=${DSSONE_PUBLIC_IP}" \
            -addext "subjectAltName=IP:${DSSONE_PUBLIC_IP},IP:127.0.0.1,DNS:localhost" 2>/dev/null || true
    else
        log "no TLS certificates found; run certbot manually after setting DNS (or generate an IP SAN cert for IP-only installs):"
        log "  certbot certonly --standalone -d <your-domain>"
        log "  cp /etc/letsencrypt/live/<your-domain>/fullchain.pem ${DSSONE_SSL_DIR}/server.crt"
        log "  cp /etc/letsencrypt/live/<your-domain>/privkey.pem ${DSSONE_SSL_DIR}/server.key"
    fi

    # Set up cert renewal hook if certbot is installed and the cert directory exists
    if [[ -d /etc/letsencrypt ]] && [[ ! -f "${DSSONE_CONF_DIR}/certbot-renew-hook.sh" ]]; then
        cat > "${DSSONE_CONF_DIR}/certbot-renew-hook.sh" <<'HOOK_EOF'
#!/bin/sh
# Certbot renewal hook: reload the DSS ONE server to pick up new certs.
systemctl reload dssone-server 2>/dev/null || true
HOOK_EOF
        chmod +x "${DSSONE_CONF_DIR}/certbot-renew-hook.sh"
        # Register the hook (certbot reads /etc/letsencrypt/renewal-hooks/deploy/)
        mkdir -p /etc/letsencrypt/renewal-hooks/deploy
        ln -sf "${DSSONE_CONF_DIR}/certbot-renew-hook.sh" \
            /etc/letsencrypt/renewal-hooks/deploy/dssone-reload
    fi

    # ---- Enable and start services ----
    log "enabling and starting services"
    systemctl daemon-reload
    systemctl enable "${DSSONE_SERVICE_NAME}" 2>/dev/null || true
    systemctl enable "${DSSONE_AGENT_SERVICE_NAME}" 2>/dev/null || true

    # Start server first, then agent listener
    systemctl start "${DSSONE_SERVICE_NAME}" || log "WARN: ${DSSONE_SERVICE_NAME} failed to start — check binary placement and config"
    systemctl start "${DSSONE_AGENT_SERVICE_NAME}" || log "WARN: ${DSSONE_AGENT_SERVICE_NAME} failed to start"

    # ---- Run migrations ----
    log "running database migrations"
    if [[ -x "${DSSONE_BIN_DIR}/dssone-server" ]]; then
        run_migrations || log "WARN: migrations failed — run 'dssone-server -migrate' manually"
    else
        log "WARN: dssone-server binary not staged; skipping migrations"
    fi

    log "--- installation complete ---"
    log "next steps:"
    log "  1. copy the dssone-server binary to ${DSSONE_BIN_DIR}/"
    log "  2. configure TLS: certbot certonly --standalone -d <your-domain>"
    log "  3. review ${DSSONE_CONF_FILE}"
    log "  4. check status:  $(basename "$0") status"
}

# ---------------------------------------------------------------------------
# Subcommand: upgrade
# ---------------------------------------------------------------------------
do_upgrade() {
    require_root

    log "--- starting DSS ONE upgrade ---"

    # Stop services
    log "stopping services"
    systemctl stop "${DSSONE_AGENT_SERVICE_NAME}" 2>/dev/null || true
    systemctl stop "${DSSONE_SERVICE_NAME}" 2>/dev/null || true

    # Back up configuration
    local backup_dir="${DSSONE_CONF_DIR}/backup-$(date +%Y%m%d-%H%M%S)"
    log "backing up configuration to ${backup_dir}"
    mkdir -p "${backup_dir}"
    cp -a "${DSSONE_CONF_FILE}" "${backup_dir}/" 2>/dev/null || true

    # Re-run install (idempotent — it will not re-create users, databases etc.)
    do_install

    log "--- upgrade complete ---"
}

# ---------------------------------------------------------------------------
# Subcommand: status
# ---------------------------------------------------------------------------
do_status() {
    log "=== DSS ONE status ==="

    # Service status
    for svc in "${DSSONE_SERVICE_NAME}" "${DSSONE_AGENT_SERVICE_NAME}"; do
        if systemctl list-unit-files "${svc}.service" >/dev/null 2>&1; then
            local state
            state="$(systemctl is-active "${svc}.service" 2>/dev/null || echo "inactive")"
            local enabled
            enabled="$(systemctl is-enabled "${svc}.service" 2>/dev/null || echo "disabled")"
            echo "  ${svc}:  state=${state}  enabled=${enabled}"
        else
            echo "  ${svc}:  not installed"
        fi
    done

    # Database connectivity
    if command -v pg_isready >/dev/null 2>&1; then
        if pg_isready -q 2>/dev/null; then
            echo "  postgresql:  accepting connections"
        else
            echo "  postgresql:  not ready"
        fi
    fi

    # Version
    if [[ -x "${DSSONE_BIN_DIR}/dssone-server" ]]; then
        echo "  binary:      ${DSSONE_BIN_DIR}/dssone-server"
        "${DSSONE_BIN_DIR}/dssone-server" -version 2>/dev/null || true
    else
        echo "  binary:      not staged"
    fi

    # nftables
    if command -v nft >/dev/null 2>&1; then
        echo "  nftables:    $(nft list ruleset inet dssone 2>/dev/null | head -1 || echo 'not loaded')"
    fi

    # avahi
    if command -v avahi-browse >/dev/null 2>&1; then
        echo "  avahi:       $(systemctl is-active avahi-daemon 2>/dev/null || echo 'inactive')"
    fi

    # TLS
    if [[ -f "${DSSONE_SSL_DIR}/server.crt" ]]; then
        echo "  tls cert:    present ($(stat -c %y "${DSSONE_SSL_DIR}/server.crt" 2>/dev/null | cut -d. -f1))"
    else
        echo "  tls cert:    not configured"
    fi
}

# ---------------------------------------------------------------------------
# Subcommand: uninstall
# ---------------------------------------------------------------------------
do_uninstall() {
    require_root

    log "--- uninstalling DSS ONE (data retained) ---"

    # Stop services
    log "stopping services"
    systemctl stop "${DSSONE_AGENT_SERVICE_NAME}" 2>/dev/null || true
    systemctl stop "${DSSONE_SERVICE_NAME}" 2>/dev/null || true

    # Disable and remove systemd units
    log "removing systemd units"
    systemctl disable "${DSSONE_SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${DSSONE_AGENT_SERVICE_NAME}" 2>/dev/null || true
    rm -f /etc/systemd/system/${DSSONE_SERVICE_NAME}.service
    rm -f /etc/systemd/system/${DSSONE_AGENT_SERVICE_NAME}.service
    systemctl daemon-reload

    # Remove mDNS file
    rm -f "${DSSONE_MDNS_FILE}"

    # Remove nftables file and include line
    rm -f "${DSSONE_NFT_FILE}"
    if [[ -f /etc/nftables.conf ]]; then
        sed -i "\|include \"${DSSONE_NFT_FILE}\"|d" /etc/nftables.conf
    fi
    nft delete table inet dssone 2>/dev/null || true

    log "--- uninstall complete ---"
    log "data and configuration remain at ${DSSONE_INSTALL_DIR} and ${DSSONE_CONF_DIR}"
    log "run '$(basename "$0") purge' to remove everything including data"
}

# ---------------------------------------------------------------------------
# Subcommand: purge
# ---------------------------------------------------------------------------
do_purge() {
    require_root

    log "--- purging DSS ONE (all data will be removed) ---"
    echo ""
    echo "  This will PERMANENTLY DELETE:"
    echo "    - ${DSSONE_INSTALL_DIR}  (binaries, data, logs)"
    echo "    - ${DSSONE_CONF_DIR}    (configuration, TLS certs)"
    echo "    - PostgreSQL database '${DSSONE_DB_NAME}' and role '${DSSONE_DB_USER}'"
    echo "    - system users: ${DSSONE_SYSTEM_USER}, ${DSSONE_ACQ_USER}"
    echo ""

    # Uninstall first (removes services, nft, mDNS)
    do_uninstall

    # Confirm data deletion
    read -rp "Type 'PURGE' to confirm deletion of all data: " confirm
    if [[ "${confirm}" != "PURGE" ]]; then
        log "purge cancelled"
        exit 0
    fi

    log "removing data directories"
    rm -rf "${DSSONE_INSTALL_DIR}"
    rm -rf "${DSSONE_CONF_DIR}"

    log "removing PostgreSQL database and role"
    su - postgres -c "psql -v ON_ERROR_STOP=1 -c \
        \"DROP DATABASE IF EXISTS ${DSSONE_DB_NAME};\"" 2>/dev/null || true
    su - postgres -c "psql -v ON_ERROR_STOP=1 -c \
        \"DROP ROLE IF EXISTS ${DSSONE_DB_USER};\"" 2>/dev/null || true

    log "removing system users and groups"
    userdel "${DSSONE_ACQ_USER}" 2>/dev/null || true
    groupdel "${DSSONE_ACQ_GROUP}" 2>/dev/null || true
    userdel "${DSSONE_SYSTEM_USER}" 2>/dev/null || true
    groupdel "${DSSONE_SYSTEM_GROUP}" 2>/dev/null || true

    log "--- purge complete ---"
}

# ---------------------------------------------------------------------------
# Subcommand: migrate (run dssone-server -migrate)
# ---------------------------------------------------------------------------
run_migrations() {
    log "running database migrations"
    export DLP_DATABASE_URL="postgres://${DSSONE_DB_USER}:${DSSONE_DB_PASS}@localhost:5432/${DSSONE_DB_NAME}?sslmode=disable"
    export DLP_MIGRATE_DATABASE_URL="${DLP_DATABASE_URL}"
    "${DSSONE_BIN_DIR}/dssone-server" -migrate || return 1
}

# ---------------------------------------------------------------------------
# Main dispatch
# ---------------------------------------------------------------------------
usage() {
    cat <<EOF
Usage: sudo $(basename "$0") <subcommand>

Subcommands:
  install     Provision the system and start DSS ONE
  upgrade     Stop, back up, re-install, restart
  status      Show service, database and version status
  uninstall   Stop and remove systemd units (keeps data)
  purge       Full removal including all data
EOF
    exit 1
}

case "${1:-}" in
    install)   do_install ;;
    upgrade)   do_upgrade ;;
    status)    do_status ;;
    uninstall) do_uninstall ;;
    purge)     do_purge ;;
    *)         usage ;;
esac
