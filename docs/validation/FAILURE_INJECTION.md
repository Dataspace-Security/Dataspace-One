# Failure injection plan

> **PLAN ONLY -- NOTHING HERE HAS BEEN EXECUTED.** Expected behaviour is derived from reading
> the code and the ADRs, not from observation.
> [scripts/windows/Inject-Failures.ps1](scripts/windows/Inject-Failures.ps1) has never been run.

Two postures apply ([../adr/0004-agent-safety.md](../adr/0004-agent-safety.md)): the DLP core
**fails open** (a failure never blocks the user's work, except a per-policy fail-closed
budget expiry), and patching **fails safe** (a failure never installs something unverified).
Run every case on a disposable VM or the staging control plane, never on a shared one.

| ID | Failure | How to inject | Expected agent behaviour | Expected console behaviour | Recovery |
| --- | --- | --- | --- | --- | --- |
| FI-01 | Control plane unreachable | Firewall rule blocking the agent listener port, 2 h | Keeps applying the last policy; spools events; retries with backoff; no CPU spin | Device goes stale after the heartbeat window | Remove rule; spool drains, no duplicates |
| FI-02 | Server TLS certificate expired | Install an expired cert on the staging agent listener | Refuses the connection (no fallback to insecure); keeps monitoring offline | Device stale | Restore valid cert |
| FI-03 | Clock skew +10 min / -10 min | Disable time sync; set the device clock | Patch ticket validity checked against local clock: a ticket outside its window is refused, never installed; DLP continues | Target reports the refusal reason | Restore time sync; next sync re-issues tickets |
| FI-04 | Disk full on data dir / spool | Fill the volume holding the data directory | Event spool stops growing at its bound; agent stays up and logs; patch staging refuses for lack of space rather than writing a partial file | Device health warning if reported | Free space |
| FI-05 | Corrupted spool | Truncate / overwrite a spool file with random bytes while the agent is stopped | Agent starts, quarantines or skips the bad record, keeps the rest | No ingest of garbage (server rejects unknown channel/verdict) | Delete the bad file if not auto-handled |
| FI-06 | Corrupted staged patch | Flip one byte in the staged file | Re-hash mismatch: install **refused**; target `failed` | Target shows failure | Re-dispatch the deployment |
| FI-07 | Package revoked mid-download | Revoke the package in the console during download | Download/install abandoned; nothing executed | Target cancelled/failed | none |
| FI-08 | Service killed during install | `taskkill /F` the agent (or `kill -9`) while the installer runs | On restart, reports the in-progress target honestly (installed/failed after checking), never re-runs blindly | Target state consistent with the machine | none |
| FI-09 | Reboot loop | Package that triggers a reboot each boot | `reboothealth` stops the loop after its bound and reports | Target failed | Revert snapshot |
| FI-10 | Policy bundle bad signature | Serve a bundle with a modified payload (staging test hook or MITM in lab) | Bundle refused; last good bundle stays active | Rollout shows the device not on the new version | Publish a correctly signed bundle |
| FI-11 | Pinned patch key mismatch | Issue a ticket signed by a key the device has not pinned | Ticket refused; nothing installed | Target failed with verification error | Rotate properly (`-rotate-patch-key`) |
| FI-12 | Rotation document tamper | Modify a byte of the delivered rotation document | Document refused; device keeps the old pinned keys | Device not on the new rotation seq | Re-deliver the genuine document |
| FI-13 | Object store 403 / timeout on presigned URL | Bucket policy denying GET, or a network delay proxy | Download retried within bounds then failed; partial file discarded | Target failed/retrying | Restore bucket policy |
| FI-14 | Expired presigned URL | Hold the download until the URL TTL (`-patch-presign-ttl`, default 5m, bounds 30s..15m) passes | 403 from object store; agent asks for a new grant (bounded by the grant ceiling) | Grant counter increments | none |
| FI-15 | SIEM sink down | Stop the SIEM receiver | Agent unaffected; server queues/retries delivery per sink settings | Status page / sink health shows degraded | Restart sink |
| FI-16 | DB failover during agent upload | Trigger primary failover (see `deploy/production/POSTGRES_HA.md`) during heavy event upload | Agent retries; no event lost or duplicated (idempotent event ids) | Brief 5xx then recovery | none |

Record each case in [RESULTS_TEMPLATE.md](RESULTS_TEMPLATE.md) with the injection time, the
first agent log line reacting to it, and the recovery time.
