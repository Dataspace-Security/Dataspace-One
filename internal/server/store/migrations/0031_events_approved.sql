-- Remote approvals, the browser/AI-prompt channel's answer to the same
-- question justify already answers for the person at the keyboard: an
-- approve policy asks someone else, and this is where their decision
-- becomes visible on the event it decided.
--
-- Mirrors justification/justification_declined (0015) rather than reusing
-- them: a justification is the user's own words about their own work, an
-- approval is a different person's decision about someone else's request,
-- and collapsing the two into one column would lose which happened.
alter table events add column approved boolean not null default false;

-- The triage query this exists for: show me every operation someone else
-- had to sign off on.
create index events_approved_idx on events (tenant_id, occurred_at desc)
    where approved;
