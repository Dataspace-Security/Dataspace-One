# macOS lab plan

> **PLAN ONLY -- NOTHING HERE HAS BEEN EXECUTED.** Written without a Mac. Every expected
> result is a hypothesis. [scripts/macos/smoke-macos.sh](scripts/macos/smoke-macos.sh) has
> never been run.

Hosts: macOS 14 and macOS 15 on Apple silicon; one Intel Mac if available.

**macOS enforcement in Stage 5 is detect-only.** The Endpoint Security system extension
does not exist in working form (`deploy/shims/macos` is scaffolding). It needs Xcode, an
Apple Developer ID, the `com.apple.developer.endpoint-security.client` entitlement granted
by Apple, notarization and an MDM approval profile; none of these exist. Every enforce-mode
case below is **expected: detect-only until the ES extension is built, entitled and signed**.

Names from the source:

- No `.pkg` installer exists in this repository. Install is the agent's own command, run as
  root by hand or by an MDM script: `sudo dssone-agent install -server <url> -token <token>`.
  A signed/notarized pkg is a prerequisite for MDM rollout and is **not built**.
- launchd job: label `com.dataspace.dssone.agent`, plist
  `/Library/LaunchDaemons/com.dataspace.dssone.agent.plist`, loaded with
  `launchctl bootstrap system` (`internal/agent/service/install_darwin.go`).
- Verdict socket: `/var/run/dssone/verdict.sock` (`internal/agent/verdict/listener_darwin.go`).
- Patch prompt: none. `internal/agent/patch/prompt_other.go` always returns
  `ErrPromptUnsupported`, treated as NoAnswer; admin install-now and the deadline still work.

| ID | Case | Precondition | Steps | Expected | Evidence | Script function |
| --- | --- | --- | --- | --- | --- | --- |
| MAC-001 | Install | Clean snapshot, token | `sudo dssone-agent install -server ... -token ...` | Plist written; `launchctl print system/com.dataspace.dssone.agent` shows running | command output | `test_install` |
| MAC-002 | MDM-driven install | Test MDM (Jamf/Intune) with a script payload | MDM runs the same command | Same as MAC-001; token not left in MDM logs readable by users | MDM logs | manual |
| MAC-003 | Enrollment | MAC-001 | `dssone-agent status`; console device page | Enrolled; device visible; heartbeat current | status, screenshot | `test_enroll` |
| MAC-004 | ES entitlement absent | Agent policy in `enforce` mode | Check agent log and heartbeat | Agent runs **monitor-only and says so**: local enforcer stub returns `ErrNoShim`; log states enforcement unavailable and monitoring continues; heartbeat `shim_healthy` false; console `enforcement_capable` false; rollout gate counts the device as not shim-attached | log excerpt, console | `test_monitor_only` |
| MAC-005 | Verdict socket hardening | MAC-001 | `ls -ld /var/run/dssone /var/run/dssone/verdict.sock`; connect as a non-root user | Directory root-owned, not a symlink; non-root peer refused (LOCAL_PEERCRED check) | output | `test_socket` |
| MAC-006 | Channels without the extension | Monitor policy | Repeat the Windows channel steps for `file`, `clipboard`, `print`, `usb`, `network_share`, `fim` | Record which produce events on macOS; anything the collectors do not implement on darwin is an expected gap, not a pass. No block in any case | events in console | `test_channels` |
| MAC-007 | Browser channels | Chrome with the extension and native host | Upload / paste / AI prompt with canary | `browser_upload`, `ai_prompt`, `ai_response` events via the native host; extension-side behaviour recorded | console | `test_channels` |
| MAC-008 | Patch: no prompt | Deployment with deadline | Let it stage | No dialog appears (expected); target stays `staged` until admin install-now or deadline | console | manual |
| MAC-009 | Patch: admin install-now and deadline | MAC-008 | Console install-now; separately let deadline pass | Installs on admin trigger and at deadline within the window | console, logs | manual |
| MAC-010 | Uninstall | MAC-001 | `sudo dssone-agent uninstall` (then repeat with `-purge` on a fresh snapshot) | `launchctl bootout` done; plist removed; no system extension present (`systemextensionsctl list` shows none from Dataspace); data dir removed only with `-purge` | output | `test_uninstall` |
