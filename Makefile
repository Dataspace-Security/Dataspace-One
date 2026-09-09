.PHONY: build test test-db lint fmt clean db-up db-down

# Tests that need PostgreSQL bring their own via testcontainers. Docker's socket
# is not in the same place on every machine -- Docker Desktop, Colima, and
# rootless Docker all differ -- so ask Docker where it is rather than guessing.
DOCKER_HOST ?= $(shell docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)
export DOCKER_HOST
# The path the socket appears at *inside* a container, for the reaper sidecar.
export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE ?= /var/run/docker.sock

build:
	go build ./...

# The tenant isolation suite skips without a database. That is right for a quick
# local loop and wrong for CI, where an unverified tenant boundary must not pass
# as a green build -- so CI=1 turns the skip into a failure.
test:
	go test ./...

test-ci:
	CI=1 go test -race -count=1 ./...

# Just the tenant boundary, verbosely. Run this after any schema change.
test-isolation:
	go test -count=1 -v -run 'TestEvery|TestApp|TestReads|TestQuery|TestForeign|TestUnbound|TestTenant|TestInsert|TestUpdate|TestWrites|TestCross|TestAppendOnly|TestSystem|TestInTenant' ./internal/server/store/

fmt:
	gofmt -w .

lint:
	gofmt -l . && go vet ./...

# A long-lived local database, as an alternative to a container per test run.
# Point tests at it with DLP_TEST_DATABASE_URL.
db-up:
	docker compose -f deploy/docker-compose.yml up -d postgres

db-down:
	docker compose -f deploy/docker-compose.yml down -v

clean:
	rm -rf bin dist
