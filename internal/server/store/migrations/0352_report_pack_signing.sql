-- Migration 0352: sign generated compliance report packs (G-83).
--
-- A report pack leaves the product -- emailed to a regulator, downloaded to an
-- auditor's machine -- so its integrity cannot rest on the SHA-256 alone:
-- that hash proves "this is the file that was generated", not "this deployment
-- produced it and it was not swapped since". The pack's file bytes are signed
-- with the deployment's Ed25519 patch-signing key (0068, deployment-wide, no
-- tenant_id): the same key the agent fleet already pins to verify update
-- tickets, so an auditor who trusts a patch bundle can trust a pack from the
-- same key. The public half is public material; the signature is stored next
-- to the pack's file and served with it (X-Report-Pack-Signature).
--
-- Pairs with 0353 (attestations) and 0354 (report profiles), the rest of the
-- report-pack trust chain.

alter table report_packs
    add column signature bytea not null default '',
    add column signer_key_id text not null default '';

-- Empty signature means a pack generated before this column existed (or on a
-- deployment whose signing key is not loaded): verification is then "not
-- signed", never a failed check.
