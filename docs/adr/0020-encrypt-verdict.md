# 0020: The encrypt verdict encrypts files for the workspace's devices

Status: accepted, 2026-12-09.

## Decision

- **Who opens an encrypted file:** the workspace's managed devices. Files are
  encrypted with a per-workspace file key that every enrolled agent holds.
  Outsiders, home machines and a lost USB stick cannot open them; nobody
  passes a password around.
- **Recovery:** owners can open any file in the console (Settings → File
  encryption), after a step-up and with a reason; every recovery, and every
  refused attempt, is audited. Keys can be rotated; old keys are kept, so
  older files still open.

## How

- Keys (`tenant_file_keys`, 0425) are sealed under the deployment key and made
  on first use. Devices fetch them over mTLS (`GET /api/agent/v1/file-keys`)
  and keep them sealed under their own at-rest key.
- Format (`internal/filecrypt`, `.dssenc`): magic, a JSON header (key id,
  original name, size, SHA-256), then AES-256-GCM chunks of 64 KB whose
  nonces carry a counter and a last-chunk flag and whose additional data is
  the header. Reordering, truncation and tampering fail; memory is one chunk.
- The verdict still stops the operation. Where the decision is about a local
  regular file (Linux enforcement, the same condition as quarantine), the
  agent then writes `<name>.dssenc` beside it and removes the original once
  the encrypted copy is safely on disk. Channels with no local file (upload,
  email, clipboard, print) are only blocked. Events record the encrypted path
  or why it could not be made.
- Opening: `dssone-agent open name.dssenc` sends the bytes over a local socket
  (`/run/dssone/open.sock`; on Windows the named pipe
  `\\.\pipe\dataspace-dlp-open`, first-instance only, any signed-in user,
  the caller named from its process token) to the running agent, which streams back the
  plaintext and then a status; the command keeps the output only when the
  status says the whole file authenticated. Both directions are length-framed,
  so no half-close is needed (Windows byte pipes have none). The caller writes the file with
  its own permissions, so the agent never acts on paths for a user. Each open
  is recorded with the user the kernel names (SO_PEERCRED).

## Consequences and limits

- Every enrolled device holds the key: a compromised device with root access
  can open the workspace's encrypted files. Rotation limits new files only.
- Encrypting is Linux only for now: Windows and macOS block without
  encrypting until their enforcement hooks exist. Opening works on Linux and
  Windows (an encrypted file carried from a Linux machine opens on a Windows
  one of the same workspace); not yet on macOS.
- A double-click opens: the Linux packages register `application/x-dssone-encrypted`
  (`*.dssenc` and the `DSSENC1` magic) with a desktop entry, and the MSI
  registers `.dssenc` to `dssone-session open` (a GUI program, so no console; ADR 0021), both running the same opener as `dssone-agent open -launch`, which writes
  the original beside the file (numbered if the name is taken) and opens it
  in its usual application; errors appear in a dialog. It is not
  transparent: the original is a separate file on disk.
