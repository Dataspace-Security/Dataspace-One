# Phase 2 review — shared primitives audit + install-engine re-homing

Branch `phase1-rename-unify`, Phase 2 commit `2b3bc87` (stacked on Phase 1 `e130468`).
Module `github.com/dataspace-security/dssone`.

## Verification method

Per the task, no Go toolchain is available on this host, so no build/vet/test was
run. Review is source-level: the Phase 2 diff was read for internal consistency,
import/path resolution, build-tag preservation, canonical-signature match, intact
`.pmb` handling, and absence of runtime/config/schema/wire/Postgres changes. The
coder's recorded deferred-verification plan (CI must run `go mod tidy`, then
build/vet/test with and without `-tags dssone_patch_legacy`, then windows
amd64/386 cross-builds) was read, not re-run. Absence of a green build is not
treated as a blocker, per the task.

## Scope confirmation

- Exactly one commit whose message starts `Phase 2:` exists (`2b3bc87`). Confirmed
  via `git log --all --grep "^Phase 2:"`.
- Nothing merged to `main`: `main` still points at `e130468` (Phase 1). `2b3bc87`
  is contained only by `phase1-rename-unify`.
- The Phase 2 commit changes exactly two files: `internal/agent/patch/doc.go`
  (added) and `.agents/tasks/phase2-shared-primitives/report.md` (added).

## Findings against the approved task

1. **Install-engine re-homing — confirmed.** `doc.go` is a build-tagged comment
   file. Its `//go:build dssone_patch_legacy` tag is followed by a blank line,
   then `package agent`, then a blank line, then the note — so the comment is
   detached from the package clause and is not a second package doc (the package
   doc remains on `agent.go`). No `.go` logic, identifier, exit code, or on-disk
   layout was touched. Behaviour is unchanged because the only added file is a
   comment.

2. **Build-tag invariant preserved.** Every file under `internal/agent/patch`
   carries `//go:build dssone_patch_legacy`. Per-OS files retain their ANDed
   constraints: `&& (windows)`, `&& (linux)`, `&& (darwin)`, `&& (unix)`,
   `&& (!windows)`, `&& (!windows && !linux && !darwin)`. `doc.go` carries only
   the bare `dssone_patch_legacy` tag, so it compiles for every GOOS the package
   builds on, including windows/amd64 and windows/386. The `dssone_patch_legacy`
   gate from Phase 1 is not removed.

3. **Canonical primitives exist, are intact, and the doc's claims are accurate.**
   - `manifest.HashFile(path) (int64, string, error)` exists at
     `internal/patch/manifest/bundle.go:204` and is consumed by the install
     engine with the matching 3-value return in `agent.go` (lines 1064, 1131),
     `exe_windows.go:48`, `formats.go:268`, `msix_windows.go:39`,
     `peruser_windows.go:117`. No call site was repointed or broken (none were
     changed at all).
   - `internal/patch/safezip` (`package safezip`, `safezip.go`) is present.
   - `.pmb` / `OFFPATCH ED25519` manifest handling in `internal/patch/manifest`
     (`bundle.go`, `manifest.go`) is present and untouched by this commit.

4. **No runtime identifier, config contract, DB schema, wire protocol, or
   Postgres change in Phase 2.** The commit adds only a comment file and a
   markdown report; it is structurally impossible for it to change any of those.
   Confirmed by reading the full diff.

5. **Prior-review concern resolved.** The Phase 2 commit message and `report.md`
   record that an earlier version asserted "no host-DLP equivalent exists" for
   the safe-zip and PKI rows. The current audit corrects that: it acknowledges
   the real host `archive/zip` readers (`internal/extract`, `internal/cdr/sanitize`,
   `internal/detection/macro`) and the host `crypto/x509` ECDSA-P256 CA
   (`internal/server/pki`, consumed by `agentapi`/`enrollment`/`kms` and the host
   agent client), and reaches "leave both" through concrete non-equivalence
   (in-memory content inspection vs verified extract-to-disk; in-memory/KMS-sealed
   per-tenant CA vs filesystem-backed gated-SQLite isolated-zone CA). This matches
   the task rule to leave non-equivalent primitives and document why rather than
   force a merge. No production code was repointed, consistent with the "leave
   both" conclusion.

## Observation (not a Phase 2 blocker)

`HEAD` (`7f692fa`, "feat: Phase 3 (schema) ... Postgres migrations + forced RLS")
sits on top of the Phase 2 commit and adds Postgres patch migrations. That is a
separate, later commit and is outside the scope of this Phase 2 review; the Phase
2 commit under review (`2b3bc87`) itself adds no Postgres and does not touch
schema. Phase 3 should be reviewed on its own against its own task.

## Verdict

APPROVED. No blockers. The Phase 2 commit meets the approved task: the install
engine is formally re-homed with behaviour unchanged, Phase 1 build tags and the
`dssone_patch_legacy` gate are preserved, the canonical primitives referenced by
the doc exist with matching signatures and intact `.pmb` handling, the primitive
audit reaches "leave both" on genuine non-equivalence grounds (prior false
premise corrected), and no runtime identifier, config contract, DB schema, wire
protocol, or Postgres was changed.
