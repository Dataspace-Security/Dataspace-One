-- 0242: the operation a single-use exception grant is for.
--
-- 0229 narrowed "Approve once" to the channel (and destination) of the
-- request it was approved for. A paste and an upload share one channel
-- (browser_upload), so a paste on the same site could still spend a grant
-- approved for an upload, ahead of the upload the person asked about (final
-- review 2, L-4). An exception request now records the operation it was
-- filed for (upload, paste_out, ...) when the agent sends it, and a once
-- grant carries it: the device spends the grant only on that operation.
--
-- Null on every existing row and on a request from an older agent, which
-- sends no operation: any operation on the channel, as before. Nullable with
-- no default, so adding the columns is a catalogue change only.

alter table approval_requests add column if not exists operation text;
alter table exception_grants  add column if not exists operation text;
