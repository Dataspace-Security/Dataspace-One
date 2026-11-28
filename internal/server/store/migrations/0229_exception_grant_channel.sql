-- 0229: the channel a single-use exception grant is for.
--
-- "Approve once" (0160) granted one use of the policy anywhere on the device,
-- so the first operation the policy matched spent it -- a paste on the same
-- page, say, ahead of the prompt the person actually asked about. A once
-- grant now carries the channel of the request it was approved for (and its
-- destination, when the request named one), and the device spends it only on
-- an operation on that channel and destination that went ahead.
--
-- Null for every existing grant and every time-boxed one: any channel, as
-- before. Nullable with no default, so adding it is a catalogue change only.

alter table exception_grants add column if not exists channel text;
