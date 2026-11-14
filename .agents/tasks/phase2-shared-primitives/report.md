# Phase 2 — Shared low-level primitives & install-engine re-homing

Branch: `phase1-rename-unify` (stacked on Phase 1 commit `e130468`).
Module: `github.com/dataspace-security/dssone`.

## IMPORTANT — verification status

Nothing in this phase was compiled, vetted, or tested. This is a locked-down
Windows host with **no Go toolchain, no make, no Docker**, and they cannot be
installed. All work was done as source edits. **A clean diff is NOT a green
build.** The exact commands a Go-equipped machine / CI must run are listed at
the end under "Deferred verification". Treat every claim below as *source-level
reasoning*, not as a passing build.

## What Phase 2 was and was not

- **Was:** consolidate genuinely duplicated low-level primitives (archive
  extraction, signed-bundle/manifest verification, PKI, filesystem utilities,
  hashing) onto one canonical implementation, and formally re-home / confirm the
  OS install engine under `internal/agent/patch` — packaging and placement only.
- **Was not:** porting the patch domain onto Postgres (Phase 3), un-gating the
  SQLite patch server, removing the `dssone_patch_legacy` gate, or changing any
  runtime identifier, config contract, DB schema or wire protocol.

## Primitive audit (evidence-based)

The host DLP tree (`internal/{agent,audit,detection,policy,protocol,server,
extract,fingerprint,cdr,edm,license}`, excluding `internal/patch`) was searched
with `git grep` for each primitive. Findings:

| Primitive | Host DLP (outside internal/patch) | Absorbed patch code | Decision |
|---|---|---|---|
| Safe archive (zip) extraction | **Present but a different operation.** `internal/extract/extract.go:22`, `internal/cdr/sanitize.go:24` and `internal/detection/macro.go:6` import `archive/zip`. These are **read-only, in-memory content-inspection** readers: they `zip.NewReader` over bytes and pull *text* out of containers (OOXML/ODF/nested zips) for the detectors, bounded by a byte budget, and never write a member to disk. | `internal/patch/safezip` is **verified extract-to-disk**: it writes members below a caller-created dir with `O_EXCL`, rejecting path traversal, drive letters, `.`/`..`, symlinks, case-collisions, encrypted entries and zip bombs (size/entry/ratio caps), checking CRC-32 while writing. Plus `internal/patch/manifest/bundle.go` (`.pmb` tar). | **Not equivalent — leave both.** The host readers *inspect content in memory*; `safezip` *securely materialises untrusted archives on disk*. They share only the `archive/zip` stdlib import, not the primitive: the host readers have no write path, path-safety checks, or bomb caps to reuse, and `safezip` does not extract text. Forcing a merge would either strip `safezip`'s on-disk security checks or bolt a disk-writer onto an in-memory inspector — a behaviour change in untagged host code, out of scope. |
| x509 / mTLS internal CA (PKI) | **Present and overlapping at the primitive level.** `internal/server/pki/ca.go:30` `NewCA(commonName, now)` generates a self-signed **ECDSA P-256** issuing CA via `crypto/x509` (`x509.CreateCertificate`); `issue.go` issues leaves; `internal/server/agentapi/capool.go`, `internal/server/enrollment/service.go`, `internal/server/kms/kms.go` and the host agent client (`internal/agent/client/client.go`) also use `crypto/x509`. This is a **host DLP CA/issuance primitive** (untagged). | `internal/patch/pki/pki.go` (`//go:build dssone_patch_legacy`) is also an ECDSA P-256 issuing CA with server + per-endpoint client (mTLS) certs. | **Not equivalent — leave both (host impl preferred *if* ever merged, but merge is out of scope).** Both are self-signed ECDSA-P256 issuing CAs, but they differ in every contract around that core: **persistence** (host keeps the key in memory and seals it through a `Sealer`/KMS for DB storage with `LoadCA`; patch writes `ca.pem`/`ca.key`/`server.pem`/`server.key` to the isolated-zone filesystem), **tenancy/consumers** (host = per-tenant SaaS enrollment consumed by `agentapi`/`enrollment`/`kms`; patch = single isolated-zone server + `dss-agent/1` ALPN clients, serials stored in the **gated SQLite** DB via `SerialHex`), and **gating/wire contract** (patch is behind `dssone_patch_legacy` and defines the ALPN/mTLS handshake the gated patch server speaks). Consolidating would require editing untagged host code and altering the gated patch server's mTLS/wire contract and on-disk key layout — both forbidden in Phase 2 (no wire/config/schema change, keep the gate). Candidate for a later, test-backed unification onto `internal/server/pki` once the patch domain moves off SQLite (Phase 3+). |
| Signed-bundle / manifest verification (Ed25519) | `internal/license` verifies an **Ed25519 licence token** (`dslic1` prefix, domain-separated `dataspace-dlp:license:v1:` context). Different document, different signing context, different format. | `internal/patch/manifest` signs/verifies the **`.pmb` bundle manifest** (`OFFPATCH ED25519` PEM, raw detached base64 signature over manifest bytes). | **Not equivalent** — same algorithm, different signing contexts / wire formats / key encodings. Merging would change a signed wire contract. Kept separate (task rule: leave both, note why). |
| File hashing (SHA-256 of a path) | `internal/agent/collectors/fim.go` has an **unexported** `hashFile(path) (string, error)` private to the collectors package; no exported host primitive. | `internal/patch/manifest.HashFile(path) (int64, string, error)` — already the **single canonical** helper used by 20+ call sites across the patch tree *and* the install engine (see below). | Patch tree already consolidated onto one helper. The host `hashFile` is unexported, untagged, and has a different signature/return; exporting+relocating it would touch untagged host code and change the host build for no behavioural gain. Left as-is; documented. |
| Streaming / structured hashing | `internal/agent/collectors/*` (content hashing). | `backup.copyOut` (reader+optional write), `compliance.WriteEvidence` (CSV stream), `store.chainHash` (audit hash-chain over fields). | **Different primitives**, not file-path hashing. Not duplicates; left as-is. |
| Reserved Windows device names | — | Three variants: `safezip.reservedName` (incl. `conin$`/`conout$`, COM/LPT 1-9 + unicode superscripts), `manifest.reservedDeviceName` (COM0-9/LPT0-9), `acqrequest` (CON/PRN/AUX/NUL only). | **Not equivalent** — each enforces a deliberately different, call-site-specific policy. Collapsing them would change validation behaviour (e.g. `acqrequest` would start rejecting `com1`). Left as-is per task rule. |
| Atomic file write (temp + rename) | Inline in `internal/agent/config`, `internal/agent/spool`, `internal/agent/policycache` — each rolls its own `temp := final+".tmp"; os.Rename`, **no shared helper**, no fsync. | `internal/agent/patch/fsutil.go` `writeFileAtomic` / `copyFileSync` (CreateTemp + fsync + `syncDir`). | **Not equivalent** — patch version adds fsync + directory sync for crash-safety. Introducing a shared package and repointing the untagged host callers would (a) add fsync/syncDir to host paths = behaviour change, and (b) edit untagged host code that cannot be compiled here. Left as-is; candidate for a future, test-backed refactor. |

### Net result of the audit

Host DLP equivalents **do exist** for two of the primitives (an `archive/zip`
reader set in `internal/extract`/`internal/cdr/sanitize`/`internal/detection/macro`,
and a `crypto/x509` ECDSA-P256 issuing CA in `internal/server/pki` with users in
`agentapi`/`enrollment`/`kms` and the host agent client). The audit examined each
and found them **not truly equivalent** to the patch-side code at the operation
level (in-memory content inspection vs verified extract-to-disk; in-memory/KMS-
sealed per-tenant CA vs filesystem-backed gated-SQLite isolated-zone CA), so per
the task rule ("where the two are not truly equivalent, leave both and note why
rather than forcing a merge") both were kept with the reasons recorded above. The
one primitive that *is* genuinely duplicated *within* the patch domain — file
hashing — is already consolidated onto a single canonical helper,
`manifest.HashFile`. Forcing any of the remaining merges would have changed a
signed wire format, an archive-security or validation policy, a gated mTLS/wire
contract and on-disk key layout, or host runtime behaviour in untagged code —
all explicitly out of scope for Phase 2.

### Canonical choices (confirmed, not changed)

- **File hashing:** `internal/patch/manifest.HashFile` is the one canonical
  "hash a file at a path" primitive. Confirmed callers already pointing at it
  (no repointing needed): `cmd/pmctl/{auto,main,policy}.go`,
  `internal/agent/patch/{agent,exe_windows,formats,msix_windows,peruser_windows}.go`,
  `internal/patch/{auditexport,backup,intake,repo,transfer}`,
  `internal/patch/server/{bootstrap,setup}.go`.
- **Verified zip extraction:** `internal/patch/safezip` (used by the install
  engine's `extractArchive` and by acquisition/pmctl).
- **`.pmb` manifest + Ed25519 bundle signature:** `internal/patch/manifest`
  (kept intact, patch-specific format).

## Install engine — formal re-homing (behaviour unchanged)

`internal/agent/patch` (`package agent`) is confirmed as the single, kept,
re-homed OS install/detect/rollback engine: MSI/MSU, EXE, portable, MSIX
(Windows) and deb/rpm/pkg, plus self-upgrade, reboot-health, app-quiesce and the
per-OS `platform_*` back ends.

Change made: added `internal/agent/patch/doc.go` — a build-tagged
(`//go:build dssone_patch_legacy`) file carrying a **detached** comment (not a
second package-doc; the package doc stays on `package agent` in `agent.go`) that
records the re-homing, the unchanged-behaviour guarantee, the retained build
tags, and the canonical-primitive references. No `.go` logic, identifier, exit
code, or on-disk layout was touched.

Build-tag invariant from Phase 1 verified intact via `git grep "go:build"`:
Windows files keep `//go:build dssone_patch_legacy && (windows)`; linux/darwin/
other keep their ANDed per-OS constraints. `doc.go` carries only
`dssone_patch_legacy` so it compiles for every GOOS the package builds on,
including windows/amd64 and windows/386. The only Win32/`unsafe`/`uintptr`
references remain in `exe_windows.go`, `peruser_windows.go`,
`preflight_windows.go` (all already `&& (windows)`), so 386 vs amd64 is handled
by the standard Windows syscall layer and is unchanged.

## Files changed in Phase 2

- `internal/agent/patch/doc.go` — **added**. Build-tagged re-homing note only.

(That is the entire diff. The audit above justifies why no other file needed to
change: the consolidation the phase calls for was already present or would have
violated the "no behaviour change / no wire-format change" constraints.)

## Known open item carried from Phase 1

- `go.sum` is **not** reconciled (Phase 1 left it so, and it cannot be
  reconciled here without the toolchain). CI must run `go mod tidy` first.

## Deferred verification — commands CI / a Go-equipped machine MUST run

Run from the repo root (`Dataspace-DLP`), in order. The default build excludes
the gated tree, so the absorbed code is exercised with
`-tags dssone_patch_legacy`.

```sh
# 0. Reconcile the module graph first (go.sum not yet reconciled).
go mod tidy

# 1. Default build/vet/test (host DLP tree; gated patch tree excluded).
go build ./...
go vet ./...
go test ./...

# 2. Gated patch tree — default GOOS.
go build  -tags dssone_patch_legacy ./...
go vet    -tags dssone_patch_legacy ./...
go test   -tags dssone_patch_legacy ./...

# 3. Windows, both architectures, gated (install engine + Win32 files).
#    (CGO_ENABLED=0 so cross-compile needs no C toolchain.)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags dssone_patch_legacy ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet   -tags dssone_patch_legacy ./...
GOOS=windows GOARCH=386   CGO_ENABLED=0 go build -tags dssone_patch_legacy ./...
GOOS=windows GOARCH=386   CGO_ENABLED=0 go vet   -tags dssone_patch_legacy ./...

# 4. Project build/test entrypoints.
make build
make test
```

Expected: all green. If `go vet` flags a duplicate package comment on
`package agent`, confirm `doc.go`'s comment is still detached from its `package`
clause (it is intended to be a plain comment, not a second package-doc).
