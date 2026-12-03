-- Exact hashes of verbatim passages, beside the shingle filter.
-- Empty for a fingerprint uploaded before this column. The words are not
-- stored; see internal/fingerprint/passages.go.
alter table fingerprints
    add column passages bytea not null default ''::bytea;
