-- PRD 45: workflow templates. A partner template may now hold response
-- playbooks (incident automation) as well as policies. A playbook template
-- refers to things by what is portable between workspaces -- a notification
-- route by its kind (slack, email, ...), a ticketing destination by name, a
-- policy by name -- resolved in each customer when it adopts.
alter table partner_templates drop constraint if exists partner_templates_kind_check;
alter table partner_templates add constraint partner_templates_kind_check
    check (kind in ('policies', 'playbooks'));
