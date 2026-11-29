# Runbook: rolling the server back past migration 0210 (audit hash version 2)

Status: written from the code (2026-11-28); not yet exercised in a live rollback.

## What changes at 0210

Migration `0210_audit_enrichment.sql` adds `hash_version` and the enrichment columns (role,
address, client, result, sensitive, before/after state) to `audit_log`. A server built with it
writes every new audit row as `hash_version = 2`, whose `row_hash` covers the old fields **and**
the new ones. Rows written before keep `hash_version = 1` and verify exactly as they always did.

A server binary built **before** 0210 does not know `hash_version`. Its chain check re-hashes the
version 1 fields only, so at the first version 2 row it reports

    row_hash does not match the row contents

That is a **false tamper signal**: nothing was altered. It appears wherever the old binary checks
the chain: "Verify chain" on the Audit log screen, the audit chain line of `dssone-server -verify`
(preflight), and the restore drill.

## When this happens

- **Rollback.** The image is reverted to a build before 0210 while the migrations stay applied
  (the migrator never rolls back), and that build has to read rows the newer build wrote.
- **Mixed versions during a rolling deploy.** For as long as an old replica still serves the
  console beside a new one, a chain check that lands on the old replica fails the same way.

## What to do

1. **Do not treat it as tampering yet, and do not edit audit rows.** Rewriting a row, or setting
   a version 2 row back to version 1, changes the bytes the chain covers and turns a false alarm
   into a real break.
2. Confirm it is this case: the failing row is the tenant's first version 2 row.

   ```sql
   -- as dlp_migrate or another role that bypasses RLS
   select seq, hash_version, occurred_at
   from audit_log
   where tenant_id = '<tenant id>' and seq between <failing seq> - 2 and <failing seq> + 2
   order by seq;
   ```

   If the reported `seq` is where `hash_version` changes from 1 to 2, this is the version mismatch.
   If the failure is on a version 1 row, or on a later version 2 row, it is **not** this case:
   follow the normal integrity-incident path.
3. **Roll forward.** Deploy any build at or after 0210 again; it verifies both versions, and the
   check passes. That is the fix; there is nothing to repair in the data.
4. If you must keep running the old build for a while, tell everyone who reads the Audit log
   that "Verify chain" (and `-verify`'s audit chain line) is expected to fail until the roll
   forward, and do not let a scheduled check page anyone on it. Audit rows written meanwhile by
   the old build are version 1 rows and still chain correctly; the new build verifies them.
5. For a rolling deploy, do not run "Verify chain" until every replica runs the new build.

## Why the data is not wrong

The new build chains version 1 and version 2 rows into the same sequence and checks each by its
own version. A version 2 row downgraded to version 1 to strip its enrichment fails that check,
so the mismatch on an old binary is a limit of the old binary, not of the stored chain.
