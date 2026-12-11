# Progressive Deployment Model

Dataspace One uses a shared **5-ring progressive deployment model** across **Policy bundles**, **Agent updates**, and **Patch deployments** so no change reaches the full fleet at once without telemetry and health verification.

---

## 1. The 5 Fleet Rings

Every enrolled device has a `devices.rollout_ring` assignment across five ordered rings:

1. **`pilot`** (ring `0`) — Manually pinned on chosen devices.
2. **`canary`** (ring `1`) — Derived from a stable hash of the device ID.
3. **`early`** (ring `2`) — Derived from a stable hash of the device ID.
4. **`broad`** (ring `3`) — Derived from a stable hash of the device ID.
5. **`general`** (ring `4`) — Derived from a stable hash of the device ID.

In the patch engine, a device in ring `k` also carries a virtual group token `ring:<name>` (for example `ring:pilot`), allowing group-based deployments to reference fleet rings directly.

---

## 2. Patch Deployment Ring Modes

When creating a patch deployment (`NewDeployment`), one of three `ring_mode` values is selected:

| Mode | Behaviour |
|---|---|
| **`fleet`** | Uses all 5 fleet rings (`pilot` → `general`) with speed, soak, reporting-floor, and success-rate gates. |
| **`groups`** | Uses operator-defined rings (`Ring Name: group1, group2`). Supports optional `auto_advance` and custom `soak_minutes` / `min_success_pct`. |
| **`servers`** | Targets devices tagged `server` (`tag:server`). Defaults `max_concurrent` to `1` (one server at a time) and requires a maintenance window (`window_start` and `window_end` in UTC). |

---

## 3. Speeds, Soak Times & Safety Gates

In `fleet` mode (and policy/agent rollouts), progression between rings is governed by **Speed**:

| Speed | Auto-Advance | Soak Time per Ring | Success / Health Gate |
|---|---|---|---|
| **`standard`** | Yes (inside rollout window) | **24h** (patches)<br>**30m** (policy bundles)<br>**1h** (agent updates) | **≥ 90%** verified installed (`DefaultMinSuccessPct`) for patches; crash/enforcing checks for policies |
| **`cautious`** | No (manual approval per ring) | Same as `standard` | Same gates, always pauses for a human to promote |
| **`emergency`** | Yes (no ring waits) | `0` | `0%` gate, **still auto-pauses** if the failure threshold is exceeded |

### Built-in Safety Gates

- **Reporting floor (`MinReportingForAutoPromote = 2`):**
  - The **`pilot`** ring always requires at least **2** reporting devices before auto-promoting (a 0- or 1-device pilot waits for manual promotion).
  - Later rings with **0** applicable devices are automatically skipped (`system:promoter`).
  - Later rings with **1** device widen once that device reports; larger rings require at least 2 reporting devices.
- **Auto-pause on failure (`max_failure_pct`, default `20%`):**
  - If the share of failed, drifted, unhealthy, or unverified targets in the current ring exceeds `max_failure_pct`, the deployment auto-pauses.
- **Promotion window & freeze:**
  - Auto-promotion only runs inside the tenant's configured rollout window and when promotion freeze is disabled.

---

## 4. Operator Controls

During an active deployment, operators can:

- **Pause / Resume** the rollout.
- **Advance** one ring, or **Advance remaining rings** (available once the `pilot` ring has passed).
- **Pull back** to an earlier ring, which pauses at the target ring and cancels unstarted installs in later rings.

---

## 5. Recommended Enterprise Configuration Pattern

For day-to-day operations, keep deployment creation **strategy-first** so routine rollouts only require choosing **What** (package & operation), **Strategy** (preset), and **When** (deadline), while keeping fine-tuning knobs in an optional **Overrides** section:

| Strategy Preset | Underlying Configuration | Use Case |
|---|---|---|
| **Workstation Standard** | `fleet` + `standard`, `in_window` reboot, `pre_download: true`, 7-day deadline | Routine OS and app patching |
| **High-Risk / Cautious** | `fleet` + `cautious`, `pre_download: true`, capped `max_concurrent` | Major upgrades, drivers, firmware |
| **Emergency / Zero-Day** | `fleet` + `emergency`, 24h deadline, justification required | Actively exploited CVEs / KEVs |
| **Servers & Critical Infra** | `servers`, `max_concurrent: 1`, mandatory maintenance window, `never` auto-reboot | Production servers |
| **Targeted Groups** | `groups` (custom `name: group` rings) | Department or scoped rollouts |

---

## 6. Key Source Files

- **Patch fleet rings & promotion logic:** `internal/server/patch/fleetrings.go`
- **Shared ring reporting floor & walker:** `internal/server/rollout/rings.go`
- **Policy bundle rollout & health gates:** `internal/server/rollout/rollout.go`
- **Patch deployment UI & controls:** `web/console/src/pages/patch/Deploy.tsx`
