.PHONY: hooks e2e airgap-bundle build test test-ci test-isolation accuracy vet-windows agent-windows console console-test console-dev extension-test lint fmt clean db-up db-down msi vulncheck loadtest sbom console-sbom extension-sbom race monitoring-check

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
	CI=1 go test -count=1 -timeout 40m ./...

# Phase Z deleted the SQLite server (internal/patch/{store,server,...}).
# The CI job still calls this target; it now builds the default tree only.
build-legacy:
	@echo "dssone_patch_legacy was removed; building the default tree"
	go build ./...

# Detection accuracy against the labelled corpus. Run this after any change to a
# detector, a validator, or the confidence model -- docs/DETECTION.md §3 makes it
# a release gate, and the same numbers are asserted by the corpus test suite.
accuracy:
	go run ./cmd/dssonectl accuracy -v

# Ingest-tier and console-API-tier throughput against a real Postgres -- see
# BenchmarkIngestThroughput and BenchmarkConsoleEventsList's own comments in
# internal/server/ingest/loadtest_test.go and internal/server/api/loadtest_test.go
# for what each does and does not establish. -run '^$' skips each package's
# ordinary tests, which -bench alone would otherwise also run.
loadtest:
	go test -run '^$$' -bench BenchmarkIngestThroughput -benchtime=3s ./internal/server/ingest/...
	go test -run '^$$' -bench BenchmarkConsoleEventsList -benchtime=3s ./internal/server/api/...

# Just the tenant boundary, verbosely. Run this after any schema change.
test-isolation:
	go test -count=1 -v -run 'TestEvery|TestApp|TestReads|TestQuery|TestForeign|TestUnbound|TestTenant|TestInsert|TestUpdate|TestWrites|TestCross|TestAppendOnly|TestSystem|TestInTenant' ./internal/server/store/

fmt:
	gofmt -w .

lint: vet-windows
	gofmt -l . && go vet ./...
	cd web/console && npm run typecheck

# Race detector on the store, ingest, and metrics packages -- the three with
# the most concurrent database paths and the hand-rolled Prometheus surface
# that serves /metrics.
race:
	CI=1 go test -race -count=1 ./internal/server/store/
	CI=1 go test -race -count=1 ./internal/server/ingest/
	CI=1 go test -race -count=1 ./internal/server/metrics/

# Validate that the monitoring artifacts are internally consistent: the alert
# rules and the dashboard reference only metrics the server declares, the
# dashboard is valid JSON and the rules valid YAML.
monitoring-check:
	bash deploy/monitoring/verify-monitoring.sh

# Known, reachable vulnerabilities in the module graph. Call-graph based, so a
# vulnerable function nothing in this binary ever calls does not fail the
# build -- ADR-0009 named "no scheduled vulnerability scan" as a real gap in a
# repository whose whole pitch is eight direct dependencies; a small surface
# nobody watches for new CVEs is not actually a small risk.
#
# Installed with the toolchain go.mod pins, read from go.mod rather than
# hardcoded here -- the same "one place, not two" reasoning ci.yml's
# go-version-file: go.mod comment gives. Left to `go install`'s own toolchain
# selection, it satisfies govulncheck's own (lower) go.mod requirement with
# whatever minimal released toolchain covers that, which can be older than
# what this module is pinned to and unable to parse this module's std-lib
# usage.
vulncheck:
	GOTOOLCHAIN=$$(awk '/^toolchain /{print $$2}' go.mod) go install golang.org/x/vuln/cmd/govulncheck@latest
	"$$(go env GOPATH)/bin/govulncheck" ./...

# ADR-0009's "What is still missing" named this by name: "nothing emits an
# SBOM with the release." CycloneDX over the Go module graph -- go.sum
# already pins and verifies every module's content, so this reads the same
# graph rather than trusting a second source of truth.
#
# Same toolchain-pinning reasoning as vulncheck above: left to its own
# default, `go install` can resolve the tool against an older toolchain than
# this module requires.
sbom:
	mkdir -p dist
	GOTOOLCHAIN=$$(awk '/^toolchain /{print $$2}' go.mod) go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest
	"$$(go env GOPATH)/bin/cyclonedx-gomod" mod -json -output dist/sbom.json -licenses .

# The console is a separate toolchain, so it gets its own targets rather than
# being wedged into the Go ones.
console:
	cd web/console && npm ci && npm run build

console-test:
	cd web/console && npm run test

# The console's half of the SBOM gap: CycloneDX over its own npm tree,
# against the exact install `make console`'s own npm ci just resolved --
# no separate resolve step to drift from what actually ships.
console-sbom:
	mkdir -p dist
	cd web/console && npm ci && npx --yes @cyclonedx/cyclonedx-npm --output-format json --output-file ../../dist/console-sbom.json

# Same idea for the browser extension's npm tree. Ships as
# dist/extension-sbom.json on every release (the CRX may be absent when
# DSSONE_EXTENSION_KEY is unset; the SBOM still names what that tree would
# pull). A combined SBOM across Go + console + extension remains future work.
extension-sbom:
	mkdir -p dist
	cd web/extension && npm ci && npx --yes @cyclonedx/cyclonedx-npm --output-format json --output-file ../../dist/extension-sbom.json

# The extension is a separate artefact with its own manifest and lifecycle, so
# it has its own suite. It runs the real content script against a real DOM --
# for three releases it was reviewed and never executed.
extension-test:
	cd web/extension && npm run test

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

# Deterministic release build for every target, with checksums. The same script
# CI runs -- a pipeline nobody can run on their own machine is a black box, and
# the first time you need to reproduce a release is the day the pipeline breaks.
# The offline install bundle for the private edition: images, manifests, schema
# bootstrap and checksums in one tarball. Needs a running Docker daemon to save
# the images; everything it assembles is checked by `go test ./deploy`.
airgap-bundle:
	scripts/airgap-bundle.sh

release:
	scripts/build-release.sh

# The Windows installer. Needs WiX or msitools, which this environment does not
# have -- the script says so and exits rather than producing a half-package. The
# source is deploy/msi/dataspace-dlp-agent.wxs and has never been built.
msi:
	scripts/build-msi.sh

# Builds the release twice, from two different directories, and checks the
# binaries are byte-identical. The second directory is the part that matters:
# CI and a laptop never share a path, and that is what -trimpath exists for.
verify-reproducible:
	scripts/verify-reproducible.sh

# Cross-compiled agent binaries, unstamped, for a quick local check. Use
# `make release` for anything anyone else will run.
agent-windows:
	GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o bin/dssone-agent-amd64.exe ./cmd/dssone-agent
	GOOS=windows GOARCH=386 go build -ldflags "-s -w" -o bin/dssone-agent-386.exe ./cmd/dssone-agent

# A long-lived local database, as an alternative to a container per test run.
# Point tests at it with DLP_TEST_DATABASE_URL.
db-up:
	docker compose -f deploy/docker-compose.yml up -d postgres

db-down:
	docker compose -f deploy/docker-compose.yml down -v

clean:
	rm -rf bin dist

# End-to-end smoke test: real server, real PostgreSQL, real console in
# Chromium. Own CI job (.github/workflows/e2e.yml), not part of test-ci —
# a Chromium failure must not read as a tenant-isolation miss. See e2e/README.md.
e2e:
	e2e/run.sh

# The local checks that stand in for CI while pipeline.yml runs in fast mode:
# quick ones before each commit, the slow ones (tests, build, E2E) before a
# push. See scripts/githooks.
hooks:
	scripts/githooks/install.sh
