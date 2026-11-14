#!/bin/sh
# Runs bootstrap.sql with this deployment's own role passwords, which the
# .sql file has no way to read from the environment on its own -- Postgres's
# docker-entrypoint-initdb.d executes a mounted .sql file by piping it
# straight into psql with no -v flags, and a bare `psql -f` gets none either.
#
# Reads BOOTSTRAP_*_PASSWORD rather than the DLP_*_PASSWORD names an operator
# actually sets in .env, deliberately: those three feed straight into the
# server and migrate containers' own DLP_DATABASE_URL /
# DLP_MIGRATE_DATABASE_URL, which cmd/dssone-server reads directly, and
# TestEveryEnvironmentVariableInAManifestIsRead (deploy/deploy_test.go)
# checks every DLP_ variable a manifest sets against that binary's own
# source. Handing this postgres-only, bootstrap-only value to the server
# under that same prefix would either fail that check or, worse, pass it by
# accident and imply cmd/dssone-server has some use for it, which it does not.
# airgap/compose.yml maps the DLP_ name to the BOOTSTRAP_ one at the point
# these values enter the postgres service's own environment.
#
# Only used by the air-gap manifest. deploy/docker-compose.yml's postgres
# service mounts nothing here at all: README's local-dev walkthrough runs
# `psql ... -f deploy/bootstrap.sql` by hand, with no -v flags, which is
# exactly the case bootstrap.sql's own \if :{?var} guards default from.
#
# Not `exec psql ...`: Postgres's own entrypoint decides whether to run this
# file as its own process or source it into the entrypoint's shell, based on
# whether the executable bit survived being copied into the bundle and bind
# mounted. `exec` is safe in the first case and replaces the entrypoint's own
# shell entirely in the second, aborting the rest of container startup after
# psql exits. A plain call is correct either way.
set -eu

psql -v ON_ERROR_STOP=1 \
    --username "${POSTGRES_USER:-postgres}" \
    --dbname "${POSTGRES_DB:-dlp}" \
    -v migrate_password="${BOOTSTRAP_MIGRATE_PASSWORD:-change-me-in-production}" \
    -v app_password="${BOOTSTRAP_APP_PASSWORD:-change-me-in-production}" \
    -v system_password="${BOOTSTRAP_SYSTEM_PASSWORD:-change-me-in-production}" \
    -f "$(dirname "$0")/lib/bootstrap.sql"
