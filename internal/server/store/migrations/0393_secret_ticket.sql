-- One ticket attempt after a secret-shaped detector matched on an incident.
-- Cleared when the incident is reopened. Not a general playbook rule.

alter table incidents add column secret_ticket_at timestamptz;
