-- A rollout overtaken by a newer publish for the same scope.
--
-- Bundles are cumulative: a newer one carries every rule an older one did. The
-- promoter widened every rollout still marked rolling, while the console, the
-- Promote button and the Halt button act only on the newest. So an older
-- rollout kept spreading on its own soak clock behind the console's back, and
-- halting the newest to stop a bad rule did not stop the older one carrying
-- the same rule to the whole fleet.
--
-- Publishing now closes any older rolling rollout for the same scope as
-- superseded: not halted, because nobody stopped it for a reason, and not
-- complete, because it never reached every ring.
alter table policy_rollouts drop constraint policy_rollouts_status_check;
alter table policy_rollouts add constraint policy_rollouts_status_check
    check (status in ('rolling', 'complete', 'halted', 'rolled_back', 'superseded'));
