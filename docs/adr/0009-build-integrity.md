# ADR-0009: Reproducible builds and provenance, before code signing

**Status:** accepted · **Date:** 2026-09-11

## Context

We ship an executable that runs with high privilege on every endpoint in a bank. A
compromised build of the agent is a compromise of the whole fleet, delivered by us, through
the channel the customer has been told to trust. That is the supply-chain attack this
product's own threat model is built around — ADR-0004 is entirely about not pushing bad
things to fleets — and the build pipeline is the part of it we control least well.

Two separate problems hide behind the phrase "signed builds":

1. **Is this binary the one they published?** Answered by a signature or a checksum.
2. **Does that binary correspond to the source they published?** Not answered by a
   signature at all. A signature says a key-holder approved some bytes. It says nothing
   about where those bytes came from, and a signing key in a compromised pipeline signs
   whatever the pipeline hands it.

Only the second question is interesting to a regulator. RBI and CERT-In expectations around
software supply chain, and any serious bank's own vendor review, ask what a customer can
independently verify — not what we assert.

The EV code-signing certificate needed for Authenticode has a procurement lead time
measured in months and is not in hand. Waiting for it before doing any of this would mean
shipping the first customer build with no integrity story whatsoever.

## Decision

**Build reproducibly now; sign when the certificate arrives.** The two are independent, and
reproducibility is the one that answers the harder question.

`scripts/build-release.sh` produces byte-identical binaries from the same source:

- `CGO_ENABLED=0` — the host's libc stops being a build input, and the agent gets a static
  binary with nothing to resolve on a locked-down endpoint.
- `-trimpath` — the absolute build directory does not reach the binary. Without it, CI and
  a developer's laptop produce different bytes for the same commit.
- `-buildvcs=false` — Go stamps `vcs.revision`, `vcs.time`, and `vcs.modified` by default,
  which makes the output depend on git metadata rather than only on source. A source
  tarball then cannot reproduce a clone's binary, and a tarball is what an air-gapped
  customer or a regulator is handed. The commit is stamped explicitly through `-ldflags`
  instead, so it is still in the binary and still printed by `dssonectl version`.
- `toolchain` pinned in `go.mod` — two Go versions do not produce the same bytes, so "check
  the hash against ours" is meaningless without naming the compiler.

`scripts/verify-reproducible.sh` builds twice from two different directories and fails if
anything differs. It runs on every change, not at tag time: the commit that breaks
reproducibility and the tag that reveals it are usually weeks apart.

Releases carry, in descending order of how much trust they require:

| Artefact | What it proves | Trust required |
| --- | --- | --- |
| Rebuild from source | the binary corresponds to this commit | none |
| SLSA provenance attestation | this workflow, this repo, this commit built it | GitHub's signing identity |
| `SHA256SUMS` | the download was not altered in transit | ours, or a rebuild |
| Authenticode signature | *(not yet)* Windows will run it without warning | ours |

Provenance is `actions/attest-build-provenance`, signed with a short-lived certificate tied
to the workflow's OIDC identity. There is no long-lived signing key to steal.

## Consequences

- **The Windows agent is unsigned until the EV certificate arrives.** SmartScreen warns on
  first run and some managed environments will refuse it outright. This is a real
  deployment obstacle and it is the reason the certificate is an M0 item with the entitlement
  application, not an M2 one.
- A release cannot be built from a dirty tree. `build-release.sh` refuses, because a binary
  built from a tree nobody else can check out is unverifiable by construction, which
  defeats the purpose.
- The toolchain pin means bumping Go is a deliberate, visible commit that changes every
  published hash. That is correct and it is also a small ongoing cost.
- `SHA256SUMS` deliberately covers the Go binaries only. Folding the console bundle in
  would break `sha256sum -c` for the person we most want it to work for: someone rebuilding
  from source with a Go toolchain and no Node. The console ships `SHA256SUMS.console`
  alongside.
- The console bundle is reproducible in practice — verified across two paths on a pinned
  Node version with a lock file — but it depends on npm resolving identically, which is a
  weaker guarantee than the Go build's. It is not part of the reproducibility gate.

## What is still missing

Named here rather than left implicit, because a partial supply-chain story presented as a
complete one is worse than none.

- **Authenticode signing**, blocked on procurement.
- **Third-party GitHub Actions are pinned to tags, not digests.** `actions/checkout@v4` is a
  mutable reference. The release workflow avoids third-party actions entirely for the steps
  that touch artefacts — publishing uses the preinstalled `gh` CLI rather than a community
  action — but the GitHub-owned ones should move to digests.
- **No dependency review or SBOM.** `go.sum` pins and verifies module content, which is a
  real floor, but there is no scheduled vulnerability scan and nothing emits an SBOM with
  the release.

  _Amended 2026-09-21:_ `.github/workflows/vulnerabilities.yml` now runs `govulncheck`
  against the Go module graph and `npm audit` against the console and extension's npm
  trees, on every push and pull request plus a weekly schedule of its own — so a CVE
  disclosed against an already-pinned dependency is caught without waiting for an
  unrelated change to trigger a run. `.github/dependabot.yml` proposes the version bump as
  a reviewable PR across all three dependency trees and this repository's own GitHub
  Actions. Detail in
  [`docs/features/13-production-readiness-operations.md`](../features/13-production-readiness-operations.md#dependency-and-supply-chain-scanning).
  The SBOM half was still missing.

  _Amended 2026-11-28:_ `.github/dependabot.yml` was removed at the owner's request, so version
  bumps are no longer proposed automatically and are made by hand. `vulnerabilities.yml` still
  scans every push, every pull request and a weekly schedule.

  _Amended 2026-09-22:_ `scripts/build-release.sh` now generates a CycloneDX SBOM
  (`cyclonedx-gomod`) over the Go module graph and ships it as `dist/sbom.json` with every
  release, attested under the same SLSA provenance as the binaries. `make sbom` runs the same
  step standalone. Scoped to the Go module graph only, not the console or extension's npm
  trees — real future work, not part of the gap this line named. Detail in
  [`docs/features/13-production-readiness-operations.md`](../features/13-production-readiness-operations.md#dependency-and-supply-chain-scanning).

  _Amended 2026-09-24:_ The console's npm tree is now covered too — `release.yml`'s Console
  step runs `@cyclonedx/cyclonedx-npm` against the same install its own build already
  resolved and ships `dist/console-sbom.json` alongside the Go one, attested the same way.
  `make console-sbom` runs it standalone.

  _Amended 2026-12-04:_ The extension's npm tree is covered the same way —
  `make extension-sbom` / `release.yml`'s Extension SBOM step writes
  `dist/extension-sbom.json`, attested with the other release subjects. Generated even when
  no CRX ships (`DSSONE_EXTENSION_KEY` unset). A single combined SBOM across Go + console +
  extension remains future work.
- **No reproducibility check by a second builder.** We verify that *we* can reproduce our
  own build. A rebuilder operated by someone else is what turns that into an independent
  claim.
