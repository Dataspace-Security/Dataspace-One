.PHONY: build test test-ci test-isolation vet-windows agent-windows console console-test console-dev lint fmt clean db-up db-down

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

lint: vet-windows
	gofmt -l . && go vet ./...
	cd web/console && npm run typecheck

# The console is a separate toolchain, so it gets its own targets rather than
# being wedged into the Go ones.
console:
	cd web/console && npm ci && npm run build

console-test:
	cd web/console && npm run test

console-dev:
	cd web/console && npm run dev

# The agent targets Windows, so it must be built and vetted for Windows on
# every change -- a compile error in code nobody on this team can run locally is
# found at release time otherwise.
#
# unsafeptr is disabled for the collectors package only. It handles memory the
# operating system owns (clipboard blocks from GlobalLock), where converting an
# address to a pointer is correct and the analyser has no way to know it. Every
# other package, and every other analyser on this one, still runs.
vet-windows:
	GOOS=windows GOARCH=amd64 go build ./...
	GOOS=windows GOARCH=386 go build ./...
	GOOS=windows GOARCH=amd64 go vet $$(go list ./... | grep -v '/internal/agent/collectors$$')
	GOOS=windows GOARCH=amd64 go vet -unsafeptr=false ./internal/agent/collectors/

# Cross-compiled agent binaries.
agent-windows:
	GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o bin/dlp-agent-amd64.exe ./cmd/dlp-agent
	GOOS=windows GOARCH=386 go build -ldflags "-s -w" -o bin/dlp-agent-386.exe ./cmd/dlp-agent

# A long-lived local database, as an alternative to a container per test run.
# Point tests at it with DLP_TEST_DATABASE_URL.
db-up:
	docker compose -f deploy/docker-compose.yml up -d postgres

db-down:
	docker compose -f deploy/docker-compose.yml down -v

clean:
	rm -rf bin dist
