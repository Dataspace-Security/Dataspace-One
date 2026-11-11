# Rotating the patch signing key

Status: UNVERIFIED. Written without a Go toolchain or Postgres; nothing here has been
compiled or run. CI is the first execution.

The deployment signs every patch ticket with one Ed25519 key. Devices pin its public half at
enrollment and install nothing that does not verify under a pinned key. This runbook replaces
that key without re-enrolling the fleet.

## How it works

A rotation mints a new key, retires the old one, and publishes a signed rotation document.
The document is signed by the OLD key, so devices that pin only the old key accept it. Trust
chains forward from enrollment; a network attacker cannot introduce a key.

Devices receive the documents on the existing patch sync channel (`key_rotations` in the
`patch/sync` response, asked for by `key_rotation_seq` in the request). The agent applies each
one only if all of these hold, in this order:

- a patch key is pinned, and the signature (over a domain-separated prefix plus the document)
  verifies under a currently pinned key whose id matches `signer_key_id`;
- the document decodes strictly (no unknown fields, no trailing data, version 1);
- its `seq` is exactly the last applied `seq` plus one (no skipping, no replay);
- it is not issued in the future and not past its `not_after`;
- every added key is 32 bytes, at most 8 are added, at most 16 keys end up pinned, and the
  result is never empty.

The agent writes the new keys and sequence to its identity file first, and only then uses them.
A certificate renewal keeps the rotated keys.

## Rotating

Run the rotation with the control plane's database and key environment (`DLP_DATABASE_URL`,
`DLP_SYSTEM_DATABASE_URL`, `DLP_CA_KEK` or the key manager variables):

```bash
dssone-server -rotate-patch-key -rotate-patch-key-reason "scheduled annual rotation"
```

It prints the old and new key ids and the rotation sequence, and exits non-zero on failure.
The reason is required and is recorded inside the signed document.

Add `-rotate-patch-key-revoke-old` to also tell devices to stop trusting the old key.

Then restart every API replica.

## Limits you should know about

1. Rotation chains from a key the device still trusts. It CANNOT recover from theft of the
   current private key: whoever holds that key can sign a rotation too. In that case the
   devices must be re-enrolled.
2. Other API replicas keep signing tickets with the retired key until they are restarted.
   Those tickets still verify, because devices keep the old key pinned (unless you revoked
   it). Restart the replicas after rotating.
3. A device that was offline for several rotations applies the documents in order when it
   returns, up to 8 per sync, so it catches up over a few syncs. If it cannot verify the first
   missing document it stays on its current keys and keeps working.
4. Use revoke-old to decommission a key whose private half is not believed compromised. A
   revoked key is also withheld from devices that enroll afterwards. Tickets signed by a
   revoked key stop verifying on devices that have applied the document, so make sure no
   in-flight assignment depends on it.
5. A device enrolled before rotation existed starts at sequence 0 and applies documents from
   sequence 1. A device enrolled after a rotation is told the current sequence at enrollment
   and is not sent older documents.

## Checking

- `patch_key_rotations` (deployment-wide, append-only) holds one row per rotation.
- An agent whose rotation was refused logs `patch key rotation not applied; keeping the
  current keys` with the reason, and keeps working with its previous keys.
