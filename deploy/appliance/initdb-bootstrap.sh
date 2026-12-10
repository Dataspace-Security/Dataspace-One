#!/bin/sh
# Runs once, when the appliance's PostgreSQL volume is first initialised:
# creates the dlp_migrate, dlp_app and dlp_system roles with the passwords
# install.sh generated (deploy/bootstrap.sql), read from Docker secrets so
# they never appear in the environment or the compose file.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -q \
  -v migrate_password="$(cat "$DLP_MIGRATE_PASSWORD_FILE")" \
  -v app_password="$(cat "$DLP_APP_PASSWORD_FILE")" \
  -v system_password="$(cat "$DLP_SYSTEM_PASSWORD_FILE")" \
  -f /docker-entrypoint-initdb.d/bootstrap.sql.in
