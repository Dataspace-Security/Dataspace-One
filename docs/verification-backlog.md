# Verification Backlog

Every item below is declared in code or documentation but has not been
**live-verified** — executed on real hardware, against a real deployment, or
against a real third-party service. Each entry carries the risk it creates
and the specific verification step needed to close it.

Items are ordered by risk, not by file path.

---

## 1. Windows-native collectors — never executed on Windows

**Files:** `internal/agent/collectors/aidesktop.go`, `clipboard_windows.go`,
`collectors.go`, and every `*_windows.go` collector

**Status:** Compile and vet for `windows/amd64` and `windows/386`. Never run
on a Windows machine.

**Risk:** High. Every collector the agent uses on its primary platform is
unverified. A registry read, a `GetForegroundWindow` call, or a
`ReadDirectoryChangesW` setup could fail silently or panic on real hardware.

**Verification:** The `windows-native` job in `.github/workflows/ci.yml` runs
`go test -race -count=1 ./internal/agent/collectors/` and `./internal/agent/verdict/`
on a `windows-latest` runner. It has not run yet (the packages compile and vet
for `GOOS=windows` locally, 2026-11-16): the first run of that job is what closes
this item, and a pilot on a real endpoint is still needed for the parts a
runner cannot exercise (USB device stack, kernel shim).

**Blocked on:** The first CI run of that job.

---

## 2. fanotify Linux enforcement shim — never executed on Linux

**Files:** `internal/agent/verdict/fanotify_linux.go`,
`internal/agent/verdict/fanotify_core.go`

**Status:** Unit tests pass. The shim has never run on a Linux host with a
removable mount marked for `FAN_OPEN_PERM`.

**Risk:** High. The entire Linux enforcement path is unverified. The
`StartLocalEnforcer` function requires `CAP_SYS_ADMIN`; whether the agent
process gets it in a real deployment, whether `unix.FanotifyInit` returns a
valid fd, and whether `resolve()` correctly classifies a write-to-USB open
are all unobserved.

**Verification:** Spin up a Linux VM, give the agent `CAP_SYS_ADMIN`, attach a
USB stick, and confirm that a `block` verdict for a write-to-USB rule is
actually applied (the write fails with EPERM before reaching the filesystem).
Also confirm that a rule not matching the content allows the write through.

---

## 3. macOS — no collectors, no enforcement shim

**Files:** `internal/agent/collector/listener_darwin.go`,
`internal/agent/verdict/listener_darwin.go`

**Status:** Stubs exist. Both return `ErrEnforcerUnavailable`.

**Risk:** Medium. A macOS endpoint enrolled today heartbeats and receives
policy but reports no observations. The endpoint is invisible.

**Verification:** Blocked on the Apple Endpoint Security entitlement (external,
discretionary, months-long wait). Design is done; implementation can proceed
immediately once the entitlement lands.

---

## 4. Linux collectors — no platform-specific collectors

**Files:** No `clipboard_linux.go`, no `usbid_linux.go`, no filesystem-watcher
for Linux beyond the portable `ReadDirectoryChangesW`-equivalent.

**Status:** The fanotify shim covers enforcement on Linux. Collection is
portable-only (polling, not kernel events).

**Risk:** Medium. A Linux endpoint can enforce but cannot observe file
activity, USB, clipboard, or print without the portable collectors.

**Verification:** Build and run the portable collectors on a Linux VM. Confirm
that file events are detected via inotify polling, USB via `/sys/class/block`,
clipboard via X11/Wayland IPC.

---

## 5. Object store and log lake — never compiled or run on real infrastructure

**Files:** `cmd/dssone-server/objstore.go`, `internal/server/lake/sink.go`,
`internal/server/lake/reader.go`, `internal/server/lake/retention.go`

**Status:** Written without a Go toolchain or Docker. Never compiled, never run.

**Risk:** High. A deployment that enables `-lake-enabled` or `-objectstore-backend s3`
gets nothing verified. The retention sweep's partition-dropping logic, the lake
sink's backpressure handling, and the S3 client path are all untested against
a real object store.

**Verification:** Start MinIO (`deploy/examples/compose.minio.yml`), set
`-objectstore-backend s3` and `-lake-enabled`, ingest events, and confirm
objects appear in the bucket. Confirm the retention sweep deletes them past
the window. Confirm `tiered` mode backpressure is propagated to the agent.

---

## 6. Patcher merge (Phases 1–7) — never built or tested on real infrastructure

**Files:** `internal/patch/`, `internal/server/patch/`, `internal/agent/patch/`,
`deploy/msi/`

**Status:** Written without a Go toolchain, Docker, or msitools. README states
plainly: "Treat every merged-platform claim as unproven until CI and a
real-endpoint pilot say otherwise." **Since then, on a Linux host with Docker
(2026-11-16):** `go build ./...`, `go vet`, the whole `internal/server/api`,
`store`, `patch`, `agentapi` and `rollout` suites, and `make e2e` (78 checks in a
real browser against a real server and PostgreSQL) pass; a real agent enrolled
over verified TLS, received signed bundles and patch keys, and was driven from the
console; the Patcher product gate, the Needed-patches report and the rollout were
exercised with real data. Not yet done: the MSI build and install on a Windows
VM, a Windows endpoint running the patch agent, and a real vendor package
through download, stage and install.

**Risk:** High, down from Critical for the control plane; still Critical for
the Windows install path.

**Verification:** Run `make msi` and install the package on a Windows VM, then
take one signed vendor package through approve, deploy, stage and install on it.

---

## 7. HashiCorp Vault — never tested against a real Vault

**Files:** `internal/server/kms/vault.go`

**Status:** Tested against a stand-in implementing the documented Transit
contract. Never connected to a real HashiCorp Vault.

**Risk:** Medium. The stand-in covers request shape, key-version markers,
token renewal, 4xx vs 5xx, and TLS. It does not cover Vault's actual
response bodies, its seal behavior, its performance under load, or its
behaviour during a rolling upgrade.

**Verification:** Spin up a Vault dev server, configure a Transit key,
run enrollment, bundle publish, and rotation against it. Confirm the
envelope-encryption path works end to end.

---

## 8. Browser extension — never run in Chrome

**Files:** `web/extension/content.js`, `web/extension/background.js`

**Status:** DOM-tested (content script loaded into a real DOM by the test
harness). Loaded once in headless Chrome 158 (2026-11-24, CDP
`Extensions.loadUnpacked`), unpacked and from inside the packaged
`dssone.crx`: the manifest loads and the ID is `kjmlincpmmlchhfolkpeodjfbdbfedah`.
That run found the manifest named an `icon128.png` that did not exist, which
made Chrome refuse to load the extension at all. Nothing was exercised beyond
loading.

**Not verified — install by the agent** (`internal/agent/browserinstall`,
docs/deploy/browser-extension.md): a browser installing `dssone.crx` through
the force-install policy `dssone-agent install` writes (needs root on Linux, a
domain/MDM-managed Windows machine, or an MDM-managed Mac), the Windows
registry writes (tested against a fake registry only), and the browser
starting `dssone-browser-host` from the registered manifest.

**Risk:** Medium. MV3 service worker lifecycle, content script injection
order, and the `chrome.runtime` messaging path are all untested in the
browser they ship for.

**Verification:** Load the extension in Chrome via `chrome://extensions`
developer mode. Confirm prompt interception, paste interception, and
upload interception work on ChatGPT, Claude, and Copilot. Confirm the
assistant-host list updates after the extension speaks to the agent.

---

## 9. `dssonectl` commands — not all live-verified

**Files:** `cmd/dssonectl/*.go`

**Status:** Unit tests exist for `label`, `sanitize`, and `scan`. `content`,
`patch`, and `license` commands have tests but have not been verified against
a real server end to end.

**Risk:** Low. These are operator tools, not the agent path.

**Verification:** Run `dssonectl content sign`, `dssonectl content show`,
`dssonectl patch keygen`, `dssonectl patch build`, and `dssonectl license show`
against a running server. Confirm each command's output matches the expected
document shape.

---

## 10. Restore drill — never executed against a real backup

**File:** `scripts/restore-drill.sh`

**Status:** Written, documented, wired into CI. The CI job creates a fresh
database, migrates it, dumps it, restores it, and runs `-verify`. This
proves the dump/restore path against an empty database. It does not prove it
against a database that has been running for months with real data, real
sealed values, and a real KEK rotation in its history.

**Risk:** High. The whole point of `-verify` is that it catches sealed values
that cannot be opened. A fresh database has no sealed values to test that
against.

**Verification:** Run a server against a real database for a period (a week,
a month), then run the restore drill against a `pg_dump` of that database.
Confirm `-verify` reports every sealed value as openable. Also test the
`-accept-kek-change` path by intentionally providing a wrong KEK.

---

## Closing a verification item

When an item is closed:
1. Update its status here to `[x] Verified — <date> — <who>`.
2. Add a one-line note in the relevant feature file's "Shipped" section
   pointing to the verification evidence.
3. If the verification found a defect, add it to the defect log in
   `docs/PROGRESS.md`.
