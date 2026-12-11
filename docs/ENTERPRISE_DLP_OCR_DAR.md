# Enterprise Endpoint DLP: Offline Multi-Engine OCR & Data-at-Rest (DAR) — Master Plan

> **Status:** Frozen Architecture Baseline & Detailed 7-Phase Implementation Plan
> **Scope:** 100% offline, zero cloud AI/LLM, cross-platform for Windows 10/11, macOS, and Linux. Consolidates all OCR, DIU/DIM, DAR, DSPM, security, and validation requirements into one authoritative document.

---

## 1. Architecture Overview & Diagram

![Enterprise Endpoint DLP Architecture](design/enterprise-dlp-ocr-dar.jpg)

### 1.1 Exact Flow (Including Embedded-Media Loop, `Uninspected` Path & Decoupled DSPM)

```mermaid
flowchart TD
    subgraph FP["Fast Path (Highest Priority · < 500 ms–2s)"]
        FPA["Clipboard Text & Screenshots"]
    end
    subgraph RT["Real-Time DLP (DIU + DIM · High Priority · Reserved Capacity)"]
        RTA["Open · View · Save · Print · Upload · AI Prompt · USB · Email"] --> OBS["Endpoint Enforcement Adapters + Event Correlator"]
    end
    subgraph DAR["Data at Rest (DAR · Low Priority · Adaptive Throttle)"]
        DARA["DAR Scheduler (Initial · Incremental · Scheduled · On-Demand)"] --> JRN["ChangeJournal (USN · FSEvents · fanotify) + Reconciliation"]
        JRN --> DSPM["Decoupled DSPM Metadata (Owner · ACLs · Location · Last Accessed · Dupes)"]
    end

    FPA --> PRE["Pre-Filter & Content Classification (Magic Bytes · MIME · Ext Mismatch · Size/Pages)"]
    OBS --> PRE
    JRN --> PRE

    PRE -->|"Encrypted · Corrupt · Oversized · Timeout"| UNINSP["First-Class Uninspected / Pending (Hold)"]
    PRE -->|"DOCX · XLSX · PPTX · PDF Text · Bounded Archives"| NAT["Native Text Extractor (internal/extract)"]
    NAT -->|"Embedded Images & Mixed-PDF XObjects"| PREP["Image Preprocessing (Orient · Deskew · Denoise · Contrast · 2x Upscale · Threshold)"]
    PRE -->|"Images · Scanned PDFs"| PREP

    PREP --> OCR["4-Tier Offline OCR Router (OCRCapabilities + Quality Assessment)"]
    OCR -->|"Tier 1"| O1["OS-Native (WinRT / Vision)"]
    OCR -->|"Tier 2"| O2["Bundled Tesseract (eng + hin + regional)"]
    OCR -->|"Tier 3 (Default Adv)"| O3["RapidOCR (ONNX CPU Subprocess)"]
    OCR -->|"Tier 4 (On-Demand)"| O4["PaddleOCR (Tables & Multi-Column)"]

    O1 --> RES["Structured Page-Aware OCRResult (Pages · Blocks · Calibrated Confidence · BBox · Status)"]
    O2 --> RES
    O3 --> RES
    O4 --> RES

    NAT --> DET["5-Layer Detection Engine (Regex · Checksum · Context · PHI/Proximity · EDM/Fingerprint/Similarity)"]
    RES --> DET
    DET --> POL["Unified Policy Engine (Allow · Block · Warn · Hold · Quarantine · Escalate)"]
    UNINSP --> POL
    DSPM --> POL

    POL -->|"Real-Time"| ENF["DIU/DIM Enforcement + Masked Evidence + Feedback/Tuning"]
    POL -->|"DAR"| REM["Reversible Quarantine Vault · filecrypt · Approval-Gated Delete + DAR Coverage Dashboard"]
```

---

## 2. Current Codebase Baseline vs. Target Additions

| Component | Already Implemented in Repo | Target Addition in This Plan |
|---|---|---|
| **Endpoint Enforcement** | Minifilter (Win), EndpointSecurity (macOS), `fanotify` (Linux), `web/extension/`, `internal/agent/verdict/` | Formal `EnforcementCapability` contract + explicit coverage reporting + operation-specific hold semantics. |
| **Extractors & Archives** | `internal/extract/extract.go` (`DOCX`, `XLSX`, `PPTX`, `ODF`, `PDF`, `ZIP` with `maxDepth = 3`, `maxMembers`, zip-bomb limits), `disguise.go` | Page-level PDF/Office **embedded image loop** (`word/media/*`, `xl/media/*`, `ppt/media/*`, PDF XObjects—even on mixed PDFs with `>= 32` chars text), deterministic page prioritization, and `Partially scanned` tracking. |
| **OCR Engine** | `internal/extract/ocr.go` (`tesseract` CLI via `FindTesseract()` / `TrustedTesseract()`, `20 MB` image cap, `10` images/PDF, `1 MB` output, `slot` = 1) | Image preprocessing, `OCRCapabilities` runtime probe, **4-tier router** (`OS-Native` → `Tesseract` → `RapidOCR` → on-demand `PaddleOCR`), OCR Quality Assessment, calibrated `0.0–1.0` scores, and structured `OCRResult`. |
| **Real-Time Loop** | `internal/agent/decision/loop.go` (`2s` inline / `20s` disk, `cacheEntries = 4096` keyed by `(hash, context)`) | **Fast Path** isolation, **4-layer cache keys**, `Pending (Hold)` timeout state machine, and first-class `Uninspected` policy states. |
| **DAR Discovery** | `internal/agent/discovery/` (`scanner.go`, `index.go`, `ratelimit.go`, `roots_*.go`) upserts Findings by `(device, path)`; skips OCR at `scanner.go:579` | Opt-in DAR OCR, `ChangeJournal` + health states + full rebuild reconciliation, `policy_version` cache invalidation, decoupled DSPM metadata, transactional Quarantine Vault, and 3 coverage metrics. |
| **Detection & Tuning** | `internal/detection/` (Aadhaar Verhoeff + context + `minCluster: 2` + `maskAllButLast(4)`, PAN, GSTIN, cards, secrets), `internal/edm/`, `internal/fingerprint/` | Deterministic **Relationship/Proximity graphs** (e.g., Healthcare PHI: Patient Name + MRN + Diagnosis) and **Fuzzy Similarity** (MinHash/SimHash/Winnowing). |

---

## 3. Core Contracts & Policies

### 3.1 `EnforcementCapability` & Operation Semantics
- Never advertise unsupported operations as enforced; report `EnforcementCapability` (`Platform`, `Operation`, `Supported`, `InterceptionMode`, `CanBlock`, `RequiresPrivilege`, `RequiresExtension`, `Limitations`, `TestedVersions`) to the console.
- **DIU/DIM Rule:** Never release a gated operation before its verdict is available (`File open/view` = pre-access or policy exception; `File save` = inspect staged bytes; `Print` = hold job; `Upload/AI prompt` = `2s` fast inspect → `Pending (Hold)`; `Clipboard` = Fast Path inspect; `USB` = gate write).

### 3.2 `OCRResult`, `OCRCapabilities` & Quality Assessment
- **Structured `OCRResult`:** `documentId`, `engine`, `engineVersion`, `status` (`success` | `partial` | `failed`), `pages[]` (`pageNumber`, `text`, `blocks[]` with `text`, calibrated `confidence`, `boundingBox`), `language[]`, `processingTimeMs`, `warnings[]`.
- **Runtime `OCRCapabilities`:** `Engine`, `Available`, `SupportedLanguages`, `OfflineReady`, `ModelVersion`. Never assume WinRT or macOS Vision has Hindi/regional packs installed.
- **Escalation Rules** *(printed text only unless handwriting is explicitly benchmarked)*: High calibrated confidence + good coverage → **Accept**; Medium confidence → **Tier 3 (`RapidOCR`)**; Low text coverage → **Preprocess + reprocess/escalate**; Dense tables/multi-column → **Tier 4 (`PaddleOCR`, if eligible)**; Timeout → **`Partially scanned` / `Uninspected`**.

### 3.3 4-Layer Cache Keys & Aggregate `200 MB` Budget
| Cache Layer | Key |
|---|---|
| **Extracted Content** | `file_sha256 + extractor_version + extractor_config` |
| **OCR Result** | `content_hash + ocr_engine + model_version + language + config` |
| **Classification** | `content_hash + classifier_ruleset_version` |
| **Policy Decision** | `content_hash + policy_version + action_context + destination + identity/device_context` |

- **Aggregate `200 MB` Ceiling:** Covers **Main Agent + OCR Workers + ONNX Runtime + Loaded Models + Preprocessing/IPC Buffers + Concurrent Jobs**, enforced via cgroups/Job Objects, memory-pressure model unloading, queue backpressure, and in-memory/`stdin` byte passing (zero persistent OCR text on disk; masked telemetry `XXXX XXXX 1234`).

---

## 4. Detailed 7-Phase Implementation Plan

### Phase 1 — Inspection Contract, Enforcement Baseline & Adapters
- **Targets:** `internal/extract/result.go`, `internal/policy/`, `internal/agent/decision/loop.go`, `internal/agent/verdict/`, `internal/protocol/`
- **Tasks:**
  1. Define `OCRResult`, `InspectionOutcome` (`Scanned`, `Partially scanned`, `Skipped`, `Unsupported`, `Encrypted`, `Corrupt`, `Oversized`, `Timeout`), and `EnforcementCapability`.
  2. Implement the `Pending (Hold)` timeout state machine (replacing any implicit timeout-to-allow path) and per-policy/per-action fail-open/closed rules.
  3. Separate the 4-layer cache keys while preserving `decision/loop.go`'s context cache.
  4. Wire initial `EnforcementCapability` reporting across Windows, macOS, Linux, and Browser Extension.
- **Acceptance Criteria:**
  - `2s` inline timeout transitions to `Pending (Hold)` or policy-configured fail-closed/open action (never silent allow).
  - Encrypted/corrupt files evaluate against `Uninspected` policy rules.
  - Unit tests cover all 4 cache layers and state transitions.

### Phase 2 — Page-Level Extraction & Mixed Documents
- **Targets:** `internal/extract/` (`extract.go`, `pdf.go`, `pdfimage.go`, `office_media.go`)
- **Tasks:**
  1. Replace document-wide `minPDFText = 32` gating with **per-page** native text + image XObject + coverage inspection.
  2. Extract embedded images from `DOCX`, `XLSX`, `PPTX` (`word/media/*`, `xl/media/*`, `ppt/media/*`) and vector/OLE shapes where supported, looping them to OCR.
  3. Implement deterministic page prioritization (image-heavy & sparse-text pages first) under per-page and aggregate pixel/byte/count budgets; track uninspected pages/images and emit `Partially scanned` when capped.
  4. Deduplicate overlapping native text + OCR text per page.
- **Acceptance Criteria:**
  - A 50-page PDF with text on page 1 and an Aadhaar scan on page 35 detects the Aadhaar or returns `Partially scanned` if budgeted out—never `Scanned` with a silent miss.
  - Zip-bomb (`maxDepth = 3`, `maxMembers`) and malformed-PDF tests pass.

### Phase 3 — Preprocessing, `OCRCapabilities` & Tier 1/2 Engines
- **Targets:** `internal/extract/preprocess.go`, `ocr_windows.go` (WinRT), `ocr_darwin.go` (macOS Vision), `ocr.go` (Tesseract), `internal/installers/`
- **Tasks:**
  1. Implement image preprocessing: orientation, deskew, denoise, contrast, 2× upscale, adaptive thresholding.
  2. Implement `OCRCapabilities` runtime probing for `Windows.Media.Ocr` and macOS `Vision` (language availability + offline readiness).
  3. Package `tesseract` + `tessdata_fast` (`eng`, `hin`, regional) in root-owned paths for `TrustedTesseract()`, passing bytes via `stdin` where supported.
  4. Calibrate raw confidence scores onto `0.0–1.0` and add OCR Quality Assessment (coverage + layout fragmentation).
- **Acceptance Criteria:**
  - Missing OS language pack falls back cleanly to bundled Tesseract without error.
  - Preprocessing measurably improves Aadhaar/PAN recall on skewed/low-DPI captures.

### Phase 4 — Sandboxed Advanced OCR Workers (`RapidOCR` & On-Demand `PaddleOCR`)
- **Targets:** `cmd/dssone-ocr-worker/`, `internal/extract/ocr_router.go`, `internal/installers/`
- **Tasks:**
  1. Build `dssone-ocr-worker` subprocess running `RapidOCR` (ONNX CPU, default advanced tier) and **on-demand `PaddleOCR`** (`PP-OCRv4` / `PP-Structure`, strictly when required for dense tables/multi-column layouts).
  2. Enforce OS sandboxing: Linux cgroups/seccomp/namespaces, Windows Job Objects + restricted tokens, non-admin identity, zero network access, authenticated local IPC, schema/size output validation.
  3. Implement SHA-256 model verification, signed manifests/binaries, version pinning, SBOM, and parent-controlled crash recovery.
  4. Enforce bounded escalation (`max 1` in `2s` real-time, `max 1–2` in `20s` async/DAR).
- **Acceptance Criteria:**
  - Worker crash, hang, or malicious IPC input cannot crash or elevate the main agent.
  - Tampered `.onnx` model fails SHA-256 verification and is refused.

### Phase 5 — Priority Scheduling, Enforcement Adapters & Detection Layers
- **Targets:** `internal/agent/decision/loop.go`, `internal/agent/verdict/`, `internal/detection/`
- **Tasks:**
  1. Separate **Fast Path** (clipboard/screenshots), **DIU/DIM** (reserved capacity), and **DAR** queues; implement adaptive DAR throttling (CPU, RAM, battery, foreground activity, I/O latency, real-time queue depth).
  2. Complete and test platform enforcement adapters (file open/save, print hold, clipboard, USB write gate, browser upload/AI prompt) + bypass tests.
  3. Add deterministic **Relationship/Proximity graphs** (Healthcare PHI: Patient Name + MRN + Diagnosis) and **Fuzzy Similarity** (MinHash/SimHash/Winnowing) alongside `internal/edm/` and `internal/fingerprint/`.
- **Acceptance Criteria:**
  - Background DAR OCR never degrades P95 latency of inline browser uploads.
  - All platform bypass tests pass for supported operations; unsupported ones report `Supported: false`.

### Phase 6 — DAR, Change Journals, DSPM & Transactional Remediation
- **Targets:** `internal/agent/discovery/` (`scanner.go`, `index.go`, `roots_*.go`), `internal/filecrypt/`, `internal/server/api/`, `web/console/src/`
- **Tasks:**
  1. Implement `ChangeJournal` (Windows USN Journal, macOS FSEvents, Linux `fanotify` + recursive watch) with 9 explicit health states (`Healthy` → `Overflow detected` → `Reconciliation in progress`) and full-rebuild reconciliation.
  2. Wire opt-in DAR OCR + `policy_version`-aware index invalidation in `discovery/index.go` + decoupled DSPM metadata (owner, ACLs, location, duplicates, `last_accessed`).
  3. Implement transactional, idempotent **Quarantine Vault** (copy to staging → verify hash → preserve path, owner, ACLs, attributes, xattrs, Windows ADS, links, sparse flags, timestamps → commit → remove original; safe restore on collision), `filecrypt` DR recovery, and approval-gated Delete.
  4. Build console **DAR & Scan Coverage Dashboard** reporting **Discovery**, **Inspection**, and **Content** coverage independently.
- **Acceptance Criteria:**
  - Journal overflow or dropped events automatically trigger reconciliation and update journal health.
  - Cross-volume quarantine and restore preserve file content hash and metadata atomically.

### Phase 7 — Enterprise Validation, Security & Reliability Suite
- **Targets:** `internal/detection/corpus/`, `e2e/`, cross-OS test harness
- **Tasks & Acceptance Gates:**
  1. **Corpus Benchmarks:** Normal screenshots, blurry/skewed Aadhaar/PAN photos, English/Hindi/Marathi printed docs, multi-page scanned/mixed PDFs, complex tables — measuring **Sensitive-Data Recall**, **FP Rate**, **P50/P95/P99 Latency**, **Aggregate RSS (`<= 200 MB` worst-case concurrent)**, and **CPU %**.
  2. **Security & Reliability Suite:** Malformed/adversarial docs, zip bombs, worker crash/hang/malicious-IPC injection, model tampering, agent kill mid-quarantine, journal overflow recovery, concurrent file modification during inspection, policy updates mid-scan, offline install/upgrade (zero network), and service tamper recovery.

---

## 5. Risk Register

| Risk | Mitigation |
|---|---|
| **Real-time upload stalls behind DAR OCR** | Separate priority pools with reserved real-time capacity + adaptive DAR throttling. |
| **Aggregate RSS exceeds `200 MB` under ONNX** | Out-of-process `dssone-ocr-worker` with OS hard memory limits, model unloading, and optional on-demand `PaddleOCR`. |
| **Timeout bypasses DLP (`2s` upload)** | Explicit `Pending (Hold)` state machine; never equate timeout with Allow. |
| **Mixed PDFs/Office docs hide PII in images** | Per-page XObject + media extraction regardless of native text length, with `Partially scanned` tracking. |
| **Linux `fanotify` / macOS FSEvents miss changes** | `ChangeJournal` health states + mandatory reconciliation rebuilds on overflow/loss/unsupported FS. |
| **Cross-OS confidence mismatch** | Per-engine `0.0–1.0` calibration + OCR Quality Assessment (coverage, layout, targeted dual-engine check). |
| **Temp file / telemetry data leakage** | In-memory/`stdin` byte passing (zero disk OCR text), masked matches (`XXXX XXXX 1234`), signed models/workers. |
