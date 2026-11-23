-- What each published bundle contains, why it was published, and what it was
-- restored from.
--
-- A bundle's payload is the signed bytes an agent verifies, and it does hold
-- everything -- but reading "which policies at which versions, and which
-- classifiers" out of it means loading and decoding up to 5 MB per bundle,
-- mostly dataset indexes nobody wants to look at. The console now asks that
-- question on every Policies page view ("what is not live yet?") and for any
-- two versions an operator wants compared, so the answer is recorded once,
-- at publish time, next to the payload.
--
-- manifest: policy ids with their versions and a hash of exactly what was
--   compiled for each, plus each classifier (custom detector, fingerprint,
--   dataset, label) with a hash of what was shipped. Null on bundles
--   published before this migration; the server derives the same manifest
--   from the payload for those (internal/server/bundle/manifest.go).
-- note: the publisher's own words for why. Optional in the API so existing
--   API-key automation keeps working; the console requires one.
-- restored_from: the version whose content this bundle republished, when it
--   was a restore or a rollback. Versions only ever increase -- agents refuse
--   anything older than what they hold -- so going back to old content is a
--   new version carrying old content, and this says which.
--
-- All three are written once, at insert. 0004 revoked UPDATE on this table
-- from dlp_app and that stays true: a published bundle is history.
alter table policy_bundles
    add column manifest      jsonb,
    add column note          text
        constraint policy_bundles_note_length check (char_length(note) <= 2000),
    add column restored_from bigint;
