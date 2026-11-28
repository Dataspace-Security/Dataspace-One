-- The employee role: a console account that sees only its own activity.
--
-- # The gap this closes
--
-- Every account this product had was a console role -- owner, admin,
-- analyst, auditor -- and every one of them reaches fleet-wide pages. The
-- people a policy actually affects, the employees whose upload was held or
-- who were asked for a reason, had no sign-in at all: the "My activity"
-- page (GET /api/v1/me/events) existed, but only for administrators looking
-- at their own laptop. docs/screens/my-activity.md (GA17/GA18) asks for the
-- employee's own view: their devices, their requests, the policies that
-- apply to them, and the notice.
--
-- # What the role may reach
--
-- Nothing but its own self-service surface. The API refuses an employee
-- principal on every path outside a short allow-list (api/employee.go,
-- employeeAllowed), before any handler runs, so an endpoint that was only
-- ever role-gated by "any signed-in console user" cannot leak fleet data to
-- one. The role carries no rbac permission and is not a built-in rbac role,
-- so a custom role assigned to an employee grants nothing either.
--
-- Seats are devices, not people (billing.SeatsInUse), so an employee
-- account occupies no seat.
--
-- The four constraints below are restated with the new value; nothing else
-- about them changes. tenant_oidc / tenant_saml carry it so a workspace can
-- create employees at first SSO sign-in, the realistic way a workforce
-- arrives.

alter table users drop constraint users_role_check;
alter table users add constraint users_role_check
    check (role in ('owner', 'admin', 'analyst', 'auditor', 'employee'));

alter table invitations drop constraint invitations_role_check;
alter table invitations add constraint invitations_role_check
    check (role in ('owner', 'admin', 'analyst', 'auditor', 'employee'));

alter table tenant_oidc drop constraint tenant_oidc_default_role_check;
alter table tenant_oidc add constraint tenant_oidc_default_role_check
    check (default_role in ('owner', 'admin', 'analyst', 'auditor', 'employee'));

alter table tenant_saml drop constraint tenant_saml_default_role_check;
alter table tenant_saml add constraint tenant_saml_default_role_check
    check (default_role in ('owner', 'admin', 'analyst', 'auditor', 'employee'));
