package store_test

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Tenant isolation suite.
//
// A cross-tenant leak in a data protection product is an extinction-level event
// for the company, so this file exists before the first request handler and is
// the gate every schema change passes through. Each test runs every read and
// write path as tenant A while tenant B's data is present, and fails on any row
// that crosses.

// tenantScopedTables must stay in step with the schema. A new table with a
// tenant_id and no RLS policy fails TestEveryTenantScopedTableForcesRLS, which
// is the point: the test discovers the omission, not a customer.
var tenantScopedTables = []string{
	"tenants", "users", "device_groups", "devices",
	// PRD 33 active network discovery (0480): each scanner's runs.
	"network_scans",
	// PRD 39 discovery remediation (0550), PRD 40 self-service (0551),
	// PRD 4/5 insider-risk indicators (0552).
	"remediation_settings", "remediation_batches", "remediation_actions",
	"self_service_requests", "self_service_settings",
	"insider_risk_settings", "risk_anomalies",
	// PRD 12 app control and the host report (0570).
	"device_local_admins", "local_admin_changes", "app_launch_observations",
	"device_app_control_status", "device_listeners", "device_connections",
	// PRD 13 servers (0572).
	"server_clusters", "server_cluster_members", "server_dependencies", "rolling_runs", "rolling_run_steps",
	"policies", "policy_versions", "incidents", "audit_log",
	"tenant_cas", "enrollment_tokens", "device_certificates",
	"tenant_signing_keys", "policy_bundles", "events", "sessions", "tenant_oidc",
	"policy_rollouts", "incident_notes", "identity_reveal_requests", "edm_datasets", "discovery_findings",
	"siem_destinations", "compliance_snapshots", "retention_settings",
	// Archived protected events (0133): the tenant-scoped copy of events'
	// held and open-case rows that a partition drop archives before dropping.
	"events_archive",
	// Tenant legal holds (0120): the switch that keeps an open investigation
	// (or a regulator's records) out of the retention sweep and DSAR erasure.
	"legal_holds",
	// Record numbers (0150) and analysts' "Not sensitive?" reports (0151).
	"record_numbers", "event_feedback",
	// gaps-p9 (0220-0222): break-glass reviews, SIEM delivery per hour and
	// API key usage per hour.
	"break_glass_reviews", "siem_delivery_hourly", "api_key_usage_hourly",
	"device_software", "device_commands", "approval_requests", "login_otps",
	"service_account_tokens", "ticketing_destinations", "fingerprints",
	"tenant_labels", "invitations", "custom_detectors",
	"notification_preferences", "notification_quiet_hours", "notifications", "notification_routes",
	"webhook_endpoints", "webhook_deliveries",
	"invoices", "billing_details", "plan_changes",
	// Commercial core (0070-0071). feature_prices (0069) is the deployment-wide
	// price catalogue: it has no tenant_id and no RLS, so it is deliberately
	// absent here, like deployment_key and patch_signing_key.
	"tenant_entitlements", "feature_assignments",
	// Commercial operations (0087). invoice_lines is the per-endpoint metering
	// behind an invoice, tenant-scoped with forced RLS exactly like invoices;
	// the dunning_state columns ride on tenants, which is already here.
	"invoice_lines",
	// gaps-p8 (0210): the record of audit chain checks.
	"audit_verifications",
	// gaps-p8 (0211): technician notes on a remote session.
	"remote_session_notes",
	// Superadmin plane (0073-0074). platform_audit (0073) and
	// feature_kill_switches (0074) are deployment-wide: they have no tenant_id
	// and no RLS, so they are deliberately absent here, like deployment_key,
	// patch_signing_key and feature_prices. The len(seen) == len(...) assertion
	// below stays green only because neither appears in the pg_class scan.
	// Patch domain (0064-0067). patch_signing_key (0068) is deployment-wide,
	// has no tenant_id and no RLS, so it is deliberately absent here. So is
	// patch_key_rotations (0085): deployment-wide and append-only, like it.
	"patch_bundles", "patch_source_sequences", "patch_packages",
	"patch_package_approvals", "patch_deployment_approvals",
	"patch_endpoints", "patch_deployments", "patch_targets", "patch_deployment_scope", "patch_prestage",
	// Trusted bundle-signing keys for the intake upload API (0080).
	"patch_trusted_keys",
	// SCIM Groups (0081) and fine-grained RBAC roles (0082).
	"scim_groups", "scim_group_members", "rbac_roles", "rbac_role_assignments",
	// Two-person change approvals (0083) and time-boxed break-glass elevation (0084).
	"change_approval_settings", "change_approvals", "break_glass_grants",
	// Promotion windows (0095).
	"rollout_windows",
	// Agent self-update rollouts (0096).
	"agent_update_rollouts",
	// Coverage gaps (0098).
	"coverage_settings", "device_coverage_alerts",
	// Tamper protection, uninstall codes and agent secret rotation (0097).
	"agent_security_settings", "device_agent_state", "device_tamper_reports",
	// Named destination groups (0099).
	"destination_groups",
	// Built-in detectors a tenant switched off (0190).
	"disabled_detectors",
	// Risk-adaptive DLP: watchlist and stricter-on-repeat (0100).
	"adaptive_settings", "adaptive_watchlist", "adaptive_escalations",
	// Corporate email domains for destination.account (0101).
	"tenant_account_settings",
	// Triage inbox: incident tags and trusted activity (0103).
	"incident_tags", "trusted_activity", "incident_status_history",
	// Policy context and the classification lifecycle (0490, 0491).
	"policy_context_settings", "classification_rules", "classification_settings", "file_labels", "label_history",
	// Employee false-positive reports, privacy settings and coaching notes (0104).
	"false_positive_reports", "tenant_privacy_settings", "coaching_overrides",
	// Approved exceptions on the device, offline codes, and the per-device
	// exceptions document sequence (0102).
	"exception_grants", "exception_code_keys", "device_exception_state",
	// The Outlook add-in's per-tenant token (0107).
	"mail_addin_tokens",
	// Identity and console security: sign-in settings, second factors,
	// ceremonies, SAML and its replay record (0109).
	"tenant_identity_settings", "user_totp", "user_passkeys", "auth_ceremonies",
	"tenant_saml", "saml_assertions",
	// Compliance report packs and their schedules, the employee notice, and
	// the record of data-subject erasures (0110).
	"report_pack_schedules", "report_packs", "tenant_notice_settings", "dsar_erasures",
	// Native ticketing links, response playbooks, the automation outbox and
	// data-at-rest clean-up tasks (0111).
	"incident_tickets", "playbooks", "playbook_runs", "incident_automation_queue",
	"cleanup_tasks", "cleanup_link_keys",
	// The script library, its settings, runs and per-device results (0114).
	"scripts", "script_versions", "script_settings", "script_runs", "script_run_targets",
	// The owner recovery code as a workspace sign-in setting (0116).
	"tenant_signin_recovery",
	// IT operations: capability switches, device isolations, file
	// retrievals and the quiet-FIM roll-up (0113).
	"tenant_capabilities", "device_isolations", "file_retrievals", "fim_changes",
	// Remote connect: the workspace switch, server/kiosk tags, sessions and
	// the signalling mailbox (0115).
	"remote_connect_settings", "device_remote_tags", "remote_sessions", "remote_session_signals",
	// Patching live: package CVEs, the imported KEV catalogue, deferrals,
	// auto-approve rules, reboot settings and compensating controls (0112).
	"patch_package_cves", "patch_kev", "patch_kev_imports", "patch_package_deferrals",
	"patch_auto_approve_rules", "patch_settings", "patch_compensating_controls",
	// Windows channel settings: WUfB ring deferrals and ConfigMgr (0510).
	"patch_windows_channels",
	// Configuration baselines, results, drift and remediations (0511).
	"config_baselines", "config_baseline_results", "config_baseline_drift", "config_remediations",
	// Control-plane reliability (0590-0593): Idempotency-Keys, per-tenant
	// flag overrides, background jobs, consented support bundles and the
	// release channel.
	"idempotency_keys", "tenant_feature_flags", "background_jobs", "support_bundles", "tenant_release_settings",
	// Infrastructure patching: advisories, clusters, network devices and
	// hypervisor managers, their configuration backups, changes (0600).
	"infra_advisories", "infra_clusters", "infra_targets", "infra_config_backups", "infra_changes",
	// The owner's vendor support access grant (0127).
	"tenant_support_access",
	// Automatic agent updates and one-device agent update offers (0634).
	"tenant_agent_auto_update", "device_agent_update_offers",
	// The per-workspace counts and audit mark of the mail add-in backfill (0131).
	"mail_addin_backfill_audit",
	// gaps-p3 (0160-0162): request settings, once-only notice claims and
	// verified email domains. All tenant-scoped with forced RLS.
	"approval_request_settings", "notification_claims", "tenant_domains",
	// gaps-p4: a requester's notes on their own request (0171), policy
	// explanations for employees and notice translations (0172).
	"approval_request_details", "policy_employee_explanations", "tenant_notice_translations",
	// The Overview's daily posture score (0140, build package p1).
	"posture_snapshots",
	// gaps-p5: discarded drafts (0180), rollout moves (0181), ring gates (0182).
	"policy_version_discards", "rollout_moves", "rollout_ring_gates",
	// gaps-p7 fleet: device facts, the software catalogue policy and FIM
	// watched paths (0200-0202).
	"device_facts", "software_policy", "fim_watch_paths",
	// gaps-p8 (GB9, GC3): compliance control owners and outside evidence
	// (0212); report-pack links and settings (0213).
	"compliance_control_owners", "compliance_evidence", "report_pack_links", "report_pack_settings",
	// gaps-p8 (GC10): the deletion log, the data-request log (0214) and
	// employee notice versions (0215).
	"retention_runs", "dsar_requests", "notice_versions",
	// gaps-p8 (GC5, GC6): the agent security policy (0216) and the
	// change-approval policy (0217).
	"agent_security_policy", "change_approval_policy",
	// The shared "Sign in with Google" opt-in (0250).
	"tenant_google_signin",
	// Per-tenant server settings (0347) and backup manifests (0346). Both
	// were created without a policy; 0361 forces the same isolation as the
	// rest of the tenant tables.
	"server_settings", "backup_manifests",
	// A site's content origin (0362). Devices there try it before the
	// central object store.
	"patch_distribution_points",
	"patch_relays",
	"patch_peer_sharing",
	// The one workspace halt for new patch installs (0372).
	"patch_install_halt",
	// Check-in history (0373). Kept for the tenant's event window.
	"device_checkins",
	// The imported vulnerability catalogue and the findings an agent reported
	// after matching versions it had read (0374).
	"vuln_catalogue", "vuln_findings",
	// PRD 7.17, 7.18, 14 and 36 (0610-0613): containers, Kubernetes,
	// provider-managed updates, offline bundles and distribution regions.
	"container_registries", "container_images", "container_policy", "container_remediations",
	"k8s_clusters", "k8s_running_images", "k8s_maintenance_runs",
	"cloud_managed_services", "cloud_maintenance_requests",
	"airgap_imports", "distribution_regions", "distribution_region_sites",
	// Read-only Intune or Jamf posture (0375).
	"mdm_connection", "mdm_posture", "mdm_unmanaged", "discovered_assets", "dead_letter_events", "tenant_ring_sizes", "app_control_rules", "tenant_file_keys", "directory_sync_groups", "directory_sync_members", "discovery_sources", "label_vendor_map",
	// A registry catalogue or a Kubernetes pod list (0379). Names only.
	"image_source", "image_names",
	// Endpoint reports of events their spool lost (0470).
	"device_event_drops",
	// Managed database and managed Kubernetes names (0380). Not a package install.
	"cloud_source", "cloud_names",
	// Email addresses of people who are leaving (0382). Not a user directory.
	"hr_source", "hr_emails",
	// Names of secrets (0384). Not the values, and not a rotation.
	"secret_source", "secret_names",
	// Repository names a coding assistant reports as indexed (0385). Not file bytes.
	"indexed_source", "indexed_names",
	// Operator labels for AI hosts (0386). Not a vendor contract.
	"ai_host_tiers",
	// Process names listed as MCP servers (0387). Not tool-call arguments.
	"mcp_processes",
	// Kept AI prompt and response text (0388). Not on the event row.
	"ai_transcripts",
	// Vector index names (0389). Not the vectors.
	"vector_source", "vector_names",
	// Cloud location names (0390). Not the files.
	"saas_source", "saas_names",
	// First sight of a channel or destination (0398). Not purged with events.
	"risk_first_seen",
	// Hours before an incident is overdue (0392). No row means the defaults.
	"incident_sla",
	// One claimed trial or dunning email (0383).
	"account_notices",
	// Automation workflows, their immutable versions, R3 pre-authorisations,
	// runs, per-target idempotency claims and run logs (0523, PRD 18).
	"automation_workflows", "automation_workflow_versions", "automation_preauthorisations",
	"automation_runs", "automation_run_targets", "automation_run_logs",
	// Directories the data-at-rest scan does not enter (0377).
	"discovery_exclusions",
	// The package kill switch (0363).
	"patch_blocklist",
	// Imported CVSS and EPSS figures (0365). No row means no score was imported.
	"patch_cve_scores",
	// Identity lockouts and recovery (0342, 0343, 0360).
	"user_recovery_codes", "account_lockouts", "mfa_lockouts",
	// Patch operations added after the first catalogue (0310-0358).
	"patch_maintenance_windows", "patch_network_limits", "patch_exceptions",
	"patch_endpoint_history", "notification_deliveries", "patch_reports",
	"patch_fleet_daily", "patch_intel_snapshots", "patch_acquisition_requests",
	"patch_transfer_receipts", "patch_library", "patch_library_tags",
	"patch_evidence", "patch_acq_policies", "patch_acq_policy_pending",
	"patch_acquisition_reports",
	// Patch scheduling, failure handling, distribution, encryption,
	// self-service and rule holds (0560-0564).
	"patch_blackouts", "patch_device_halts", "patch_diagnostics",
	"patch_endpoint_nics", "patch_wake_requests", "patch_site_sources",
	"device_encryption_status", "encryption_escrow", "encryption_requests", "encryption_policy",
	"patch_catalogue_apps", "patch_app_assignments", "patch_app_requests", "patch_package_dependencies",
	"patch_rule_holds",
	// Report packs and the audit export cursor (0353-0356).
	"report_pack_attestations", "report_profiles", "report_profile_versions",
	"audit_export_checkpoints", "report_pack_redaction",
	// Cloud and database connectors and their remediation history (0500).
	"cloud_connectors", "connector_actions",
	// Reports (PRD 19): saved reports, their schedules, produced files and
	// share links (0526-0529).
	"saved_reports", "saved_report_schedules", "saved_report_runs", "saved_report_links",
	// 0520: the approval workflow engine (PRD 17).
	"approval_policies", "approval_policy_versions", "approval_flow_requests", "approval_flow_events",
	// Platform gaps (0530-0536): LDAP sign-in, the sign-in history,
	// just-in-time grants, tenant structure, quotas and branding, OAuth
	// clients, and the event stream's consumers and outbox.
	"tenant_ldap_signin", "signin_events", "jit_grants", "org_units",
	"tenant_quotas", "tenant_branding", "oauth_clients",
	"stream_consumers", "stream_outbox",
	// PRD Part D 20 (0580): EDR, hypervisor and Zabbix connections.
	"tool_connections", "tool_assets", "edr_actions",
	// 0630: what an approval carried out (portal and engine requests).
	"approval_executions",
	// PRD Part H P3 (0620): EPSS history, insight findings and remediation
	// proposals.
	"patch_cve_score_history", "insight_findings", "remediation_proposals",
	// 0641: the full activity log's daily counts and device receipts.
	"device_activity_daily", "activity_receipts",
}

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// --- The boundary is actually switched on ---------------------------------

// TestEveryTenantScopedTableForcesRLS is the highest-value test here. Without
// FORCE, the table owner is exempt from its own policies, so RLS looks correct
// in review and does nothing in any environment where the app connects as the
// owner. Without a policy at all, a table is simply open.
func TestEveryTenantScopedTableForcesRLS(t *testing.T) {
	conn := adminConn(t)
	ctx := context.Background()

	rows, err := conn.Query(ctx, `
		select c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       (select count(*) from pg_policy p where p.polrelid = c.oid),
		       c.relispartition, c.relkind::text
		from pg_class c
		join pg_namespace n on n.oid = c.relnamespace
		where n.nspname = 'public'
		  and c.relkind in ('r', 'p')
		  and (c.relname = 'tenants'
		       or exists (select 1 from pg_attribute a
		                  where a.attrelid = c.oid and a.attname = 'tenant_id'
		                    and not a.attisdropped))`)
	if err != nil {
		t.Fatalf("inspect pg_class: %v", err)
	}
	defer rows.Close()

	seen := map[string]bool{}
	// Partitions of events (0076) are tables with a tenant_id too, and each must
	// be forced with a policy, but they come and go with the calendar, so they
	// are checked and counted apart from the fixed list.
	partitions := 0
	eventsKind := ""
	for rows.Next() {
		var (
			name            string
			enabled, forced bool
			policies        int
			isPartition     bool
			kind            string
		)
		if err := rows.Scan(&name, &enabled, &forced, &policies, &isPartition, &kind); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if isPartition {
			partitions++
		} else {
			seen[name] = true
		}
		if name == "events" {
			eventsKind = kind
		}

		if !enabled {
			t.Errorf("table %q has a tenant_id but row-level security is disabled", name)
		}
		if !forced {
			t.Errorf("table %q does not FORCE row level security: its owner is exempt from its own policies", name)
		}
		if policies == 0 {
			t.Errorf("table %q has RLS enabled but no policy, so it denies everything or nothing depending on the role", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	for _, want := range tenantScopedTables {
		if !seen[want] {
			t.Errorf("expected tenant-scoped table %q was not found; has it been renamed or dropped?", want)
		}
	}
	if len(seen) != len(tenantScopedTables) {
		t.Errorf("found %d tenant-scoped tables, expected %d — a new table may need adding to tenantScopedTables",
			len(seen), len(tenantScopedTables))
	}

	if eventsKind != "p" {
		t.Errorf("events has relkind %q, want \"p\" (partitioned)", eventsKind)
	}
	// events_legacy plus the three months after its boundary.
	if partitions < 3 {
		t.Errorf("found %d events partitions, want at least 3", partitions)
	}
}

// TestAppRoleCannotBypassRLS guards the other silent failure: pointing the app
// pool at a superuser or BYPASSRLS role removes the boundary entirely, and
// every other test in this file would still pass.
func TestAppRoleCannotBypassRLS(t *testing.T) {
	conn := adminConn(t)

	var super, bypass bool
	err := conn.QueryRow(context.Background(),
		`select rolsuper, rolbypassrls from pg_roles where rolname = 'dlp_app'`).Scan(&super, &bypass)
	if err != nil {
		t.Fatalf("read dlp_app role: %v", err)
	}
	if super {
		t.Error("dlp_app is a superuser; RLS does not apply to it")
	}
	if bypass {
		t.Error("dlp_app has BYPASSRLS; the tenant boundary is not enforced on the request path")
	}
}

// --- Reads ----------------------------------------------------------------

func TestReadsAreScopedToTenant(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha-bank"), newTenant(t, "beta-nbfc")

	seedTenant(t, a, "alpha")
	seedTenant(t, b, "beta")

	users, err := testDB.ListUsers(ctx, a.ID)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	for _, u := range users {
		if u.TenantID != a.ID {
			t.Errorf("ListUsers returned a user from tenant %v", u.TenantID)
		}
	}
	if len(users) != 1 {
		t.Errorf("got %d users, want 1 — tenant B's user must not appear", len(users))
	}

	devices, err := testDB.ListDevices(ctx, a.ID)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	if len(devices) != 1 || devices[0].TenantID != a.ID {
		t.Errorf("ListDevices returned %d devices, want 1 belonging to tenant A", len(devices))
	}

	policies, err := testDB.ListPolicies(ctx, a.ID)
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	if len(policies) != 1 || policies[0].TenantID != a.ID {
		t.Errorf("ListPolicies returned %d policies, want 1 belonging to tenant A", len(policies))
	}
}

// TestQueryWithoutTenantPredicateIsStillScoped is the property the whole design
// buys: a handler that forgets `where tenant_id = $1` returns its own tenant's
// rows, not everyone's. This is why the boundary lives in the database.
func TestQueryWithoutTenantPredicateIsStillScoped(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	seedTenant(t, a, "alpha")
	seedTenant(t, b, "beta")

	var count int
	err := testDB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		// Deliberately no tenant predicate.
		return tx.QueryRow(ctx, `select count(*) from users`).Scan(&count)
	})
	if err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 1 {
		t.Errorf("unfiltered count = %d, want 1 — RLS did not supply the tenant predicate", count)
	}
}

func TestForeignTenantRowIsInvisibleByID(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	bDevice := seedTenant(t, b, "beta")

	err := testDB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		return tx.QueryRow(ctx, `select id from devices where id = $1`, bDevice.ID).Scan(&id)
	})
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("err = %v, want pgx.ErrNoRows — knowing another tenant's row id must not reveal the row", err)
	}
}

// TestUnboundSessionSeesNothing checks the fail-closed default. current_setting
// returns NULL when app.tenant_id was never set, and NULL matches no row, so a
// query that escapes InTenant returns nothing rather than everything.
func TestUnboundSessionSeesNothing(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "alpha")
	seedTenant(t, a, "alpha")

	conn, err := testDB.AppPool().Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()

	for _, table := range []string{"users", "devices", "policies", "incidents", "audit_log", "tenants"} {
		var count int
		if err := conn.QueryRow(ctx, `select count(*) from `+table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("unbound session saw %d rows in %s, want 0", count, table)
		}
	}
}

// TestTenantBindingDoesNotLeakAcrossPooledConnections covers the failure mode
// ADR-0003 calls out: a pooled connection that carries its session variable to
// the next borrower silently breaks isolation. InTenant binds with
// set_config(..., is_local => true), so the binding dies with the transaction.
func TestTenantBindingDoesNotLeakAcrossPooledConnections(t *testing.T) {
	ctx := context.Background()

	// One connection in the pool, so the next acquire is guaranteed to be the
	// same physical connection the transaction just used.
	single, err := url.Parse(appURL)
	if err != nil {
		t.Fatalf("parse app url: %v", err)
	}
	q := single.Query()
	q.Set("pool_max_conns", "1")
	single.RawQuery = q.Encode()

	db, err := store.Open(ctx, store.Config{AppURL: single.String()})
	if err != nil {
		t.Fatalf("open single-connection pool: %v", err)
	}
	defer db.Close()

	a := newTenant(t, "alpha")
	seedTenant(t, a, "alpha")

	if err := db.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		var n int
		return tx.QueryRow(ctx, `select count(*) from users`).Scan(&n)
	}); err != nil {
		t.Fatalf("bound transaction: %v", err)
	}

	conn, err := db.AppPool().Acquire(ctx)
	if err != nil {
		t.Fatalf("re-acquire: %v", err)
	}
	defer conn.Release()

	var bound string
	if err := conn.QueryRow(ctx,
		`select coalesce(current_setting('app.tenant_id', true), '')`).Scan(&bound); err != nil {
		t.Fatalf("read session setting: %v", err)
	}
	if bound != "" {
		t.Errorf("recycled connection still bound to tenant %q; the next request would inherit it", bound)
	}

	var count int
	if err := conn.QueryRow(ctx, `select count(*) from users`).Scan(&count); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 0 {
		t.Errorf("recycled connection saw %d rows, want 0", count)
	}
}

// --- Writes ---------------------------------------------------------------

// TestInsertForAnotherTenantIsRejected exercises WITH CHECK. USING alone filters
// reads and would let a tenant write rows it then cannot see.
func TestInsertForAnotherTenantIsRejected(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")

	err := testDB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into users (id, tenant_id, email, role)
			values ($1, $2, 'planted@attacker.example', 'owner')`,
			store.NewID(), b.ID)
		return err
	})
	if err == nil {
		t.Fatal("insert into another tenant succeeded; WITH CHECK is missing from the policy")
	}
	if code := pgCode(err); code != "42501" {
		t.Errorf("error code = %q, want 42501 (row-level security violation): %v", code, err)
	}
}

func TestUpdateCannotMoveRowToAnotherTenant(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	seedTenant(t, a, "alpha")

	err := testDB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update users set tenant_id = $1`, b.ID)
		return err
	})
	if err == nil {
		t.Fatal("moved a row into another tenant; WITH CHECK does not cover UPDATE")
	}
	if code := pgCode(err); code != "42501" {
		t.Errorf("error code = %q, want 42501: %v", code, err)
	}
}

func TestWritesToForeignRowsAffectNothing(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	bDevice := seedTenant(t, b, "beta")

	err := testDB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update devices set hostname = 'owned' where id = $1`, bDevice.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			t.Errorf("UPDATE touched %d of another tenant's rows", tag.RowsAffected())
		}

		tag, err = tx.Exec(ctx, `delete from devices where id = $1`, bDevice.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			t.Errorf("DELETE removed %d of another tenant's rows", tag.RowsAffected())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("transaction: %v", err)
	}

	// And the row is still intact for its owner.
	devices, err := testDB.ListDevices(ctx, b.ID)
	if err != nil {
		t.Fatalf("list tenant B devices: %v", err)
	}
	if len(devices) != 1 || devices[0].Hostname == "owned" {
		t.Error("tenant B's device was modified or removed by tenant A")
	}
}

// TestCrossTenantForeignKeyIsRejected covers a gap RLS does not close on its
// own: referential integrity checks run with RLS bypassed, so a plain FK would
// let tenant A point a device at tenant B's device group -- invisible to A, but
// enough to leak group membership through a join or to break B's deletes. The
// composite FK on (tenant_id, id) makes it structurally impossible.
func TestCrossTenantForeignKeyIsRejected(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")

	bGroup, err := testDB.CreateDeviceGroup(ctx, b.ID, "beta-laptops")
	if err != nil {
		t.Fatalf("create tenant B group: %v", err)
	}

	err = testDB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into devices (id, tenant_id, device_group_id, machine_id, hostname, os)
			values ($1, $2, $3, 'MACHINE-X', 'attacker', 'windows')`,
			store.NewID(), a.ID, bGroup.ID)
		return err
	})
	if err == nil {
		t.Fatal("device in tenant A referenced a device group in tenant B")
	}
	if code := pgCode(err); code != "23503" {
		t.Errorf("error code = %q, want 23503 (foreign key violation): %v", code, err)
	}
}

// --- Append-only tables ---------------------------------------------------

func TestAppendOnlyTablesRejectUpdateAndDelete(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "alpha")

	policy, err := testDB.CreatePolicy(ctx, store.Policy{TenantID: a.ID, Name: "block-usb"})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if _, err := testDB.PublishVersion(ctx, a.ID, policy.ID, map[string]any{"verdict": "block"}, nil); err != nil {
		t.Fatalf("publish version: %v", err)
	}
	if _, err := testDB.AppendAudit(ctx, store.AuditEntry{
		TenantID: a.ID, Action: "policy.publish", TargetType: "policy", TargetID: policy.ID.String(),
	}); err != nil {
		t.Fatalf("append audit: %v", err)
	}

	statements := map[string]string{
		"update policy_versions": `update policy_versions set document = '{}'::jsonb`,
		"delete policy_versions": `delete from policy_versions`,
		"update audit_log":       `update audit_log set action = 'nothing.happened'`,
		"delete audit_log":       `delete from audit_log`,
	}

	for name, sql := range statements {
		err := testDB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql)
			return err
		})
		if err == nil {
			t.Errorf("%s succeeded; the table is not append-only for dlp_app", name)
			continue
		}
		if code := pgCode(err); code != "42501" {
			t.Errorf("%s: error code = %q, want 42501 (insufficient privilege): %v", name, code, err)
		}
	}
}

// --- Sanity ---------------------------------------------------------------

// TestSystemPoolSeesAllTenants proves the tests above are not passing simply
// because the data is missing. If this one fails, every isolation assertion in
// this file is vacuous.
func TestSystemPoolSeesAllTenants(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	seedTenant(t, a, "alpha")
	seedTenant(t, b, "beta")

	var count int
	err := testDB.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select count(*) from users where tenant_id in ($1, $2)`, a.ID, b.ID).Scan(&count)
	})
	if err != nil {
		t.Fatalf("system query: %v", err)
	}
	if count != 2 {
		t.Fatalf("system pool saw %d users across two tenants, want 2 — the isolation tests above prove nothing", count)
	}
}

func TestInTenantRejectsEmptyTenant(t *testing.T) {
	err := testDB.InTenant(context.Background(), uuid.Nil, func(context.Context, pgx.Tx) error {
		t.Error("callback ran with no tenant")
		return nil
	})
	if !errors.Is(err, store.ErrNoTenant) {
		t.Errorf("err = %v, want ErrNoTenant", err)
	}
}

// seedTenant creates one user, one device, and one policy, and returns the
// device. Everything is created through the RLS-subject pool, so the fixtures
// themselves exercise the write path.
func seedTenant(t *testing.T, tenant store.Tenant, prefix string) store.Device {
	t.Helper()
	ctx := context.Background()

	if _, err := testDB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: prefix + "@bank.example", Role: "admin",
	}); err != nil {
		t.Fatalf("seed user for %s: %v", prefix, err)
	}

	device, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: prefix + "-MACHINE-1",
		Hostname: prefix + "-laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("seed device for %s: %v", prefix, err)
	}

	if _, err := testDB.CreatePolicy(ctx, store.Policy{
		TenantID: tenant.ID, Name: prefix + "-policy",
	}); err != nil {
		t.Fatalf("seed policy for %s: %v", prefix, err)
	}

	return device
}

// The partner tables (0411) are keyed by partner_tenant_id and
// customer_tenant_id rather than tenant_id, so the check above does not see
// them; they must force row-level security with a policy all the same.
func TestPartnerTablesForceRLS(t *testing.T) {
	conn := adminConn(t)
	for _, name := range []string{"partner_customers", "partner_staff", "partner_staff_customers", "partner_link_codes", "partner_templates", "partner_template_versions", "customer_template_adoptions", "partner_branding", "partner_usage_daily", "organizations"} {
		var enabled, forced bool
		var policies int
		if err := conn.QueryRow(context.Background(), `
			select c.relrowsecurity, c.relforcerowsecurity, (select count(*) from pg_policy p where p.polrelid = c.oid)
			from pg_class c join pg_namespace n on n.oid = c.relnamespace
			where n.nspname = 'public' and c.relname = $1`, name).Scan(&enabled, &forced, &policies); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !enabled || !forced || policies == 0 {
			t.Errorf("%s: rls %v forced %v policies %d", name, enabled, forced, policies)
		}
	}
}
