# ADR-0013: dssone naming: one platform, two products, one server/agent/CLI

**Status:** accepted · **Date:** 2026-10-31

## Context

The repository started as Dataspace DLP, with binaries named for DLP. The offline patcher
shipped as its own set of binaries and its own CLI. Merging them leaves two brands, two
sets of binaries and two operator vocabularies for what the customer experiences as one
platform.

## Decision

- The platform is **Dataspace One** (module `github.com/dataspace-security/dssone`). It
  has two products, endpoint DLP and Patcher.
- There are exactly four binaries: `dssone-server`, `dssone-agent`, `dssonectl` and
  `dssone-browser-host`. The patcher's separate server, agent and CLI binaries are
  deleted, and its CLI verbs live on as `dssonectl patch keygen|build|inspect|send`.
- The `DLP_*` environment-variable contract, the `dlp_app` / `dlp_migrate` / `dlp_system`
  database roles and the `dlp` / `dlp_local` database names are **kept unchanged**.
  Renaming them is a behaviour change (the Go code, `bootstrap.sql` and every existing
  deployment read them), not a brand change.
- The Windows service runtime identity and the `dsdlp_ent_` enrolment-token prefix are
  likewise unchanged for now.

## Consequences

- Customers see one name; operators learn one set of binaries.
- The code says `dssone` while the configuration surface still says `DLP`. That mismatch
  is deliberate and will look odd in the configuration reference.
- Documentation outside the files updated with this change still uses the pre-merge
  binary names. A repo-wide documentation rename is a deferred
  branding pass.
- The MSI source filenames and some deploy and image strings still carry the older name
  in places; they are tracked separately from this decision.
- Acquisition-zone Authenticode re-homing (signing the renamed Windows binaries under the
  new identity) is **deferred**. It depends on the EV certificate procurement described in
  [ADR-0009](0009-build-integrity.md). Until then the Windows agent is unsigned.

**UNVERIFIED:** the rename has not been built on this branch. That `go build ./...`,
`go vet ./...`, `gofmt -l .`, and `go test ./deploy` pass after the rename and the
deletions is deferred to CI.

## Alternative rejected

**Rename the `DLP_*` variables and `dlp_*` roles to `DSSONE_*` / `dssone_*` at the same
time.** It would make the brand consistent everywhere. Rejected because it is a
behaviour-affecting migration across code, bootstrap SQL and every existing deployment's
secrets and roles, and bundling it with a rename that should be purely cosmetic risks a
silent configuration break (an ignored variable parses and starts fine).
