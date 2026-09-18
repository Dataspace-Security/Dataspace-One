-- Business justifications.
--
-- A justify policy is the control that makes DLP survivable in a bank: blocking
-- outright earns a helpdesk ticket and, in time, a request to switch the product
-- off, whereas asking for a reason lets legitimate work continue and leaves a
-- record an investigator can read. Both halves of the outcome land here -- what
-- the user wrote, and, when they were asked and refused, that they were asked.
--
-- `protocol.VerdictSummary` has carried a Justification field since the wire
-- format was written and nothing ever set it, because the endpoint had no way to
-- ask anyone anything. It does now (see internal/agent/browser).
--
-- Not part of the evidence gate. A justification is a sentence the user chose to
-- write about their own work, not a fragment of the data that triggered the
-- policy, and putting it behind users.may_view_evidence would hide the one field
-- that explains why an incident is benign from the analysts triaging it.
alter table events add column justification text
    constraint events_justification_len check (justification is null or length(justification) <= 2000);

-- Declined is a separate fact from "no justification recorded". One means the
-- user was asked and refused; the other means they were never asked.
alter table events add column justification_declined boolean not null default false;

-- The triage query a security officer actually runs: show me everyone who was
-- asked to justify sending customer data out, and what they said.
create index events_justified_idx on events (tenant_id, occurred_at desc)
    where justification is not null or justification_declined;
