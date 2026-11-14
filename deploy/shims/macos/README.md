> **SCAFFOLDING -- NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT OR LOADED. Contains no kernel or system-extension code.**
> UNVERIFIED.

# macOS shim design: Endpoint Security system extension

No Swift or Objective-C source exists here. Protocol: `../include/dssone_verdict.h`.
The user-mode listener exists: `internal/agent/verdict/listener_darwin.go`
(`/var/run/dssone/verdict.sock`, root-only peers, root-owned non-symlink directory).

## Design

- Create a client with `es_new_client`.
- Subscribe to AUTH events: `ES_EVENT_TYPE_AUTH_OPEN`, `AUTH_CLONE`, `AUTH_EXCHANGEDATA`, and rename/unlink/link variants as scope grows.
- Mute the extension's own process and the agent (`es_mute_process` / path muting) so the shim never asks about its own I/O.
- For each message, build a request frame and send it to the agent over the Unix socket.
- Respect the per-message deadline from Endpoint Security. Answer well before it; use a shorter internal timeout than `DSVR_SHIM_TIMEOUT_MS` when the message deadline is nearer.
- Call `es_respond_auth_result` with `ES_AUTH_RESULT_ALLOW` on every failure path: socket absent, short read, bad magic, version mismatch, timeout.
- Apply `DSVR_DECISION_DENY` as `ES_AUTH_RESULT_DENY`.
- Missing a deadline makes Endpoint Security kill the client; treat that as a hard failure of the design.

## Attach reporting

`ShimAttached` is true while an extension connection is live on the socket. See `docs/ENFORCEMENT_SHIMS.md`.
