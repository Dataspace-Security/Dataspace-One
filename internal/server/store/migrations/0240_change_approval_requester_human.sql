-- 0240: the person behind a change request.
--
-- A request filed with a service-account token is in the service account's
-- name (requested_by), but a person minted that token. The two-person rule is
-- about people: whoever minted the token that filed a request must not be
-- the one who approves it, or one person holding a token and a session is
-- both keys. requested_by_human is that person -- the requester themselves
-- for a console session, the token's minter (service_account_tokens.created_by)
-- for a token, and null where nobody is known (a legacy token with no
-- recorded minter).
--
-- Decisions themselves are taken only by a person in the console (Go refuses
-- a service-account token), so decided_by is always a person; the CHECK
-- below is the schema's copy of the Go rule, the same way no_self_approval
-- (0083) is. Nullable with no default, so adding the column is a catalogue
-- change; the constraint is added NOT VALID and validated in the same
-- migration -- every existing row has a null requested_by_human, so the
-- validation scan of this small table finds nothing to refuse.

alter table change_approvals add column if not exists requested_by_human uuid;

alter table change_approvals drop constraint if exists no_self_approval_human;
alter table change_approvals add constraint no_self_approval_human
    check (decided_by is null or requested_by_human is null or decided_by <> requested_by_human) not valid;
alter table change_approvals validate constraint no_self_approval_human;
