package reports

import (
	"context"
	"sort"
	"strings"

	"github.com/google/uuid"
)

// The registry: every dataset a report may read, and every column of each,
// as server-authored SQL. Nothing outside this file names a table or writes
// an expression. Adding a column means adding it here, with a type; the
// builder can then choose it, filter it and group by it, and nothing else.

// tsText reads a timestamp the patch control plane stores as RFC 3339 text.
// A value that is not one (an empty string for "never") is null rather than
// a cast error that would fail the whole report.
func tsText(expr string) string {
	return "(case when " + expr + " ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T' then (" + expr + ")::timestamptz end)"
}

// hoursSince is the age of a timestamp in hours, one decimal.
func hoursBetween(from, to string) string {
	return "round((extract(epoch from (" + to + ") - (" + from + ")) / 3600)::numeric, 1)"
}

var severityValues = []string{"critical", "high", "medium", "low"}

var incidentStatusValues = []string{"new", "triaged", "investigating", "waiting", "escalated", "resolved", "closed"}

var verdictValues = []string{"allow", "log", "warn", "justify", "approve", "block", "quarantine", "encrypt"}

const deviceGroupExpr = "coalesce(g.name, '(no group)')"

var registry = []Dataset{
	{
		ID:          "devices",
		Label:       "Devices",
		Description: "Every enrolled device: what it runs, when it was last seen and how its agent is doing.",
		// The fleet as it stands: a period does not narrow it unless a
		// report asks for one on enrolled_at (devices enrolled in it).
		From: `devices d
			left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id`,
		Columns: []Column{
			{ID: "hostname", Label: "Hostname", Type: TString, Expr: "d.hostname"},
			{ID: "os", Label: "Operating system", Type: TString, Expr: "d.os", Values: []string{"windows", "macos", "linux"}},
			{ID: "os_version", Label: "OS version", Type: TString, Expr: "coalesce(d.os_version, '')"},
			{ID: "agent_version", Label: "Agent version", Type: TString, Expr: "coalesce(d.agent_version, '')"},
			{ID: "device_group", Label: "Device group", Type: TString, Expr: deviceGroupExpr},
			{ID: "mode", Label: "Mode", Type: TString, Expr: "d.mode", Values: []string{"monitor", "enforce"}},
			{ID: "enrolled_at", Label: "Enrolled", Type: TTime, Expr: "d.enrolled_at"},
			{ID: "last_seen_at", Label: "Last seen", Type: TTime, Expr: "d.last_seen_at"},
			{ID: "online", Label: "Seen in the last 24 hours", Type: TBool,
				Expr: "coalesce(d.last_seen_at > now() - interval '24 hours', false)"},
			{ID: "hours_since_seen", Label: "Hours since last seen", Type: TNumber,
				Expr: hoursBetween("d.last_seen_at", "now()")},
			{ID: "retired", Label: "Retired", Type: TBool, Expr: "(d.retired_at is not null)"},
			{ID: "quarantined", Label: "Quarantined", Type: TBool, Expr: "(d.quarantined_at is not null)"},
			{ID: "rollout_ring", Label: "Rollout ring", Type: TNumber, Expr: "d.rollout_ring"},
			{ID: "bundle_version", Label: "Policy bundle version", Type: TNumber, Expr: "d.bundle_version"},
			{ID: "health_crashes", Label: "Agent crashes", Type: TNumber, Expr: "d.health_crashes"},
			{ID: "health_verdict_timeouts", Label: "Verdict timeouts", Type: TNumber, Expr: "d.health_verdict_timeouts"},
			{ID: "health_cpu_percent", Label: "Agent CPU %", Type: TNumber, Expr: "d.health_cpu_percent"},
			{ID: "health_memory_mb", Label: "Agent memory (MB)", Type: TNumber,
				Expr: "round((d.health_rss_bytes / 1048576.0)::numeric, 1)"},
			{ID: "health_spool_depth", Label: "Unsent events", Type: TNumber, Expr: "d.health_spool_depth"},
			{ID: "health_spool_blocked", Label: "Event spool blocked", Type: TBool, Expr: "d.health_spool_blocked"},
			{ID: "health_reported_at", Label: "Health reported", Type: TTime, Expr: "d.health_reported_at"},
		},
		DefaultColumns: []string{"hostname", "os", "os_version", "agent_version", "device_group", "last_seen_at"},
	},
	{
		ID:          "incidents",
		Label:       "Incidents",
		Description: "DLP incidents with their severity, status, SLA and time to resolve. The person involved is not included.",
		From: `incidents i
			left join devices d on d.tenant_id = i.tenant_id and d.id = i.device_id
			left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id
			left join policies p on p.tenant_id = i.tenant_id and p.id = i.policy_id`,
		TimeColumn: "created_at",
		Columns: []Column{
			{ID: "number", Label: "Number", Type: TNumber, Expr: "coalesce(i.number, 0)"},
			{ID: "severity", Label: "Severity", Type: TString, Expr: "i.severity", Values: severityValues},
			{ID: "status", Label: "Status", Type: TString, Expr: "i.status", Values: incidentStatusValues},
			{ID: "is_open", Label: "Open", Type: TBool, Expr: "(i.status not in ('resolved', 'closed'))"},
			{ID: "resolution", Label: "Resolution", Type: TString, Expr: "coalesce(i.resolution, '')",
				Values: []string{"false_positive", "true_positive", "accepted_risk"}},
			{ID: "channel", Label: "Channel", Type: TString, Expr: "coalesce(i.channel, '')"},
			{ID: "risk_score", Label: "Risk score", Type: TNumber, Expr: "i.risk_score"},
			{ID: "event_count", Label: "Events", Type: TNumber, Expr: "i.event_count"},
			{ID: "hostname", Label: "Device", Type: TString, Expr: "coalesce(d.hostname, '')"},
			{ID: "device_group", Label: "Device group", Type: TString, Expr: deviceGroupExpr,
				Description: "The device's group. The product records no department for a person, so this stands in for one."},
			{ID: "policy", Label: "Policy", Type: TString, Expr: "coalesce(p.name, '')"},
			{ID: "created_at", Label: "Opened", Type: TTime, Expr: "i.created_at"},
			{ID: "opened_on", Label: "Opened (day)", Type: TDate, Expr: "(i.created_at at time zone 'UTC')::date"},
			{ID: "resolved_at", Label: "Resolved", Type: TTime, Expr: "coalesce(i.resolved_at, i.closed_at)"},
			{ID: "resolved_on", Label: "Resolved (day)", Type: TDate,
				Expr: "(coalesce(i.resolved_at, i.closed_at) at time zone 'UTC')::date"},
			{ID: "sla_due_at", Label: "SLA due", Type: TTime, Expr: "i.sla_due_at"},
			{ID: "sla_breached", Label: "SLA breached", Type: TBool,
				Expr: "coalesce(i.sla_due_at < coalesce(i.resolved_at, i.closed_at, now()), false)"},
			{ID: "hours_to_resolve", Label: "Hours to resolve", Type: TNumber,
				Expr: hoursBetween("i.created_at", "coalesce(i.resolved_at, i.closed_at)")},
			{ID: "age_hours", Label: "Age (hours)", Type: TNumber, Expr: hoursBetween("i.created_at", "now()")},
			{ID: "assigned", Label: "Assigned", Type: TBool, Expr: "(i.assigned_to is not null)"},
			{ID: "reopen_count", Label: "Times reopened", Type: TNumber, Expr: "i.reopen_count"},
		},
		DefaultColumns: []string{"number", "severity", "status", "channel", "risk_score", "hostname", "policy", "created_at"},
	},
	{
		ID:          "dlp_events",
		Label:       "DLP events",
		Description: "Events the agents reported, with the verdict the policy gave. Who acted and what was moved are not included.",
		From: `events e
			left join devices d on d.tenant_id = e.tenant_id and d.id = e.device_id
			left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id
			left join policies p on p.tenant_id = e.tenant_id and p.id = e.policy_id`,
		TimeColumn:     "occurred_at",
		RequiresPeriod: true,
		Columns: []Column{
			{ID: "occurred_at", Label: "Occurred", Type: TTime, Expr: "e.occurred_at"},
			{ID: "occurred_on", Label: "Occurred (day)", Type: TDate, Expr: "(e.occurred_at at time zone 'UTC')::date"},
			{ID: "channel", Label: "Channel", Type: TString, Expr: "e.channel"},
			{ID: "operation", Label: "Operation", Type: TString, Expr: "e.operation"},
			{ID: "verdict", Label: "Verdict", Type: TString, Expr: "e.verdict", Values: verdictValues},
			{ID: "violation", Label: "Policy violation", Type: TBool, Expr: "(e.verdict not in ('allow', 'log'))",
				Description: "The policy did more than record the event: it warned, asked, blocked or protected."},
			{ID: "enforced", Label: "Enforced", Type: TBool, Expr: "e.enforced"},
			{ID: "risk_score", Label: "Risk score", Type: TNumber, Expr: "e.risk_score"},
			{ID: "severity", Label: "Severity", Type: TString, Expr: "coalesce(e.severity, '')", Values: severityValues},
			{ID: "detected_type", Label: "Detected type", Type: TString, Expr: "coalesce(e.detected_type, '')"},
			{ID: "label", Label: "Label", Type: TString, Expr: "coalesce(e.label, '')"},
			{ID: "destination_kind", Label: "Destination kind", Type: TString, Expr: "coalesce(e.destination_kind, '')"},
			{ID: "hostname", Label: "Device", Type: TString, Expr: "coalesce(d.hostname, '')"},
			{ID: "device_group", Label: "Device group", Type: TString, Expr: deviceGroupExpr},
			{ID: "os", Label: "Operating system", Type: TString, Expr: "coalesce(e.os, d.os, '')"},
			{ID: "policy", Label: "Policy", Type: TString, Expr: "coalesce(p.name, '')"},
		},
		DefaultColumns: []string{"occurred_at", "channel", "operation", "verdict", "risk_score", "hostname", "policy"},
	},
	{
		ID:          "patch_deployments",
		Label:       "Patch deployments",
		Description: "Patch deployments with how many devices each has reached, installed on and failed on.",
		From: `patch_deployments pd
			left join lateral (
				select count(*) as total,
				       count(*) filter (where t.state in ('installed', 'verified')) as installed,
				       count(*) filter (where t.state = 'failed') as failed
				from patch_targets t
				where t.tenant_id = pd.tenant_id and t.deployment_id = pd.deployment_id
			) tc on true`,
		TimeColumn: "created_at",
		Columns: []Column{
			{ID: "name", Label: "Deployment", Type: TString, Expr: "pd.name"},
			{ID: "deployment_id", Label: "Deployment id", Type: TString, Expr: "pd.deployment_id"},
			{ID: "package_id", Label: "Package", Type: TString, Expr: "pd.package_id"},
			{ID: "state", Label: "State", Type: TString, Expr: "pd.state"},
			{ID: "operation", Label: "Operation", Type: TString, Expr: "pd.operation"},
			{ID: "emergency", Label: "Emergency", Type: TBool, Expr: "pd.emergency"},
			{ID: "current_ring", Label: "Current ring", Type: TNumber, Expr: "pd.current_ring"},
			{ID: "created_at", Label: "Created", Type: TTime, Expr: tsText("pd.created_at")},
			{ID: "targets", Label: "Devices targeted", Type: TNumber, Expr: "coalesce(tc.total, 0)"},
			{ID: "installed", Label: "Installed", Type: TNumber, Expr: "coalesce(tc.installed, 0)"},
			{ID: "failed", Label: "Failed", Type: TNumber, Expr: "coalesce(tc.failed, 0)"},
			{ID: "progress_pct", Label: "Installed %", Type: TNumber,
				Expr: "(case when coalesce(tc.total, 0) > 0 then round(100.0 * tc.installed / tc.total, 1) end)"},
		},
		DefaultColumns: []string{"name", "package_id", "state", "targets", "installed", "failed", "progress_pct", "created_at"},
	},
	{
		ID:          "patch_installs",
		Label:       "Patch install results",
		Description: "Every state a device reported for a patch it was sent, newest first.",
		From: `patch_endpoint_history h
			left join patch_endpoints pe on pe.tenant_id = h.tenant_id and pe.endpoint_id = h.endpoint_id`,
		TimeColumn: "reported_at",
		Columns: []Column{
			{ID: "reported_at", Label: "Reported", Type: TTime, Expr: "h.reported_at"},
			{ID: "reported_on", Label: "Reported (day)", Type: TDate, Expr: "(h.reported_at at time zone 'UTC')::date"},
			{ID: "hostname", Label: "Device", Type: TString, Expr: "coalesce(pe.hostname, h.endpoint_id)"},
			{ID: "os", Label: "Operating system", Type: TString, Expr: "coalesce(pe.os, '')"},
			{ID: "deployment_id", Label: "Deployment", Type: TString, Expr: "coalesce(h.deployment_id, '')"},
			{ID: "package_id", Label: "Package", Type: TString, Expr: "coalesce(h.package_id, '')"},
			{ID: "state", Label: "State", Type: TString, Expr: "h.state",
				Values: []string{"assigned", "downloading", "staged", "installing", "installed", "verified", "failed", "deferred"}},
			{ID: "outcome", Label: "Install outcome", Type: TBool, Expr: "(h.state in ('installed', 'verified', 'failed'))",
				Description: "The row is a finished install, successful or not."},
			{ID: "succeeded", Label: "Succeeded", Type: TBool, Expr: "(h.state in ('installed', 'verified'))"},
			{ID: "failed", Label: "Failed", Type: TBool, Expr: "(h.state = 'failed')"},
			{ID: "exit_code", Label: "Exit code", Type: TNumber, Expr: "coalesce(h.exit_code, 0)"},
			{ID: "detail", Label: "Detail", Type: TString, Expr: "coalesce(h.detail, '')"},
		},
		DefaultColumns: []string{"reported_at", "hostname", "package_id", "deployment_id", "state", "exit_code", "detail"},
	},
	{
		ID:          "patch_endpoints",
		Label:       "Patch endpoints",
		Description: "Devices as the patch control plane sees them, with restart state and the last inventory.",
		From:        `patch_endpoints pe`,
		Where:       "pe.retired_at = ''",
		Columns: []Column{
			{ID: "hostname", Label: "Device", Type: TString, Expr: "pe.hostname"},
			{ID: "os", Label: "Operating system", Type: TString, Expr: "pe.os"},
			{ID: "os_version", Label: "OS version", Type: TString, Expr: "pe.os_version"},
			{ID: "groups", Label: "Groups", Type: TString, Expr: "pe.groups"},
			{ID: "site", Label: "Site", Type: TString, Expr: "pe.site"},
			{ID: "criticality", Label: "Criticality", Type: TString, Expr: "pe.criticality"},
			{ID: "agent_version", Label: "Agent version", Type: TString, Expr: "pe.agent_version"},
			{ID: "reboot_pending", Label: "Restart pending", Type: TBool, Expr: "(pe.reboot_pending > 0)"},
			{ID: "reboot_requested_at", Label: "Restart requested", Type: TTime, Expr: tsText("pe.reboot_requested_at")},
			{ID: "last_seen", Label: "Last seen", Type: TTime, Expr: tsText("pe.last_seen")},
			{ID: "inventory_at", Label: "Inventory reported", Type: TTime, Expr: tsText("pe.inventory_at")},
		},
		DefaultColumns: []string{"hostname", "os", "os_version", "groups", "reboot_pending", "last_seen"},
	},
	{
		ID:          "missing_updates",
		Label:       "Missing updates",
		Description: "Approved patches each device is still missing, from the same computation as the Patches page.",
		From: `unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::bool[])
			as m(hostname, os, device_group, device_state, package_id, title, severity, kev)`,
		providerArgs: 8,
		provider:     missingUpdatesProvider,
		Columns: []Column{
			{ID: "hostname", Label: "Device", Type: TString, Expr: "m.hostname"},
			{ID: "os", Label: "Operating system", Type: TString, Expr: "m.os"},
			{ID: "device_group", Label: "Device group", Type: TString, Expr: "m.device_group"},
			{ID: "device_state", Label: "Device patch state", Type: TString, Expr: "m.device_state"},
			{ID: "package_id", Label: "Package", Type: TString, Expr: "m.package_id"},
			{ID: "title", Label: "Update", Type: TString, Expr: "m.title"},
			{ID: "severity", Label: "Severity", Type: TString, Expr: "m.severity", Values: severityValues},
			{ID: "kev", Label: "Fixes a known-exploited CVE", Type: TBool, Expr: "m.kev"},
		},
		DefaultColumns: []string{"hostname", "device_group", "title", "severity", "kev"},
	},
	{
		ID:          "vulnerabilities",
		Label:       "Vulnerabilities",
		Description: "Vulnerable software found on devices, matched with CISA's known-exploited list where imported.",
		From: `vuln_findings v
			join devices d on d.tenant_id = v.tenant_id and d.id = v.device_id
			left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id
			left join patch_kev k on k.tenant_id = v.tenant_id and k.cve_id = v.cve`,
		// What is vulnerable now; a report on findings first reported in a
		// period asks for reported_at.
		Columns: []Column{
			{ID: "hostname", Label: "Device", Type: TString, Expr: "d.hostname"},
			{ID: "device_group", Label: "Device group", Type: TString, Expr: deviceGroupExpr},
			{ID: "product", Label: "Product", Type: TString, Expr: "v.product"},
			{ID: "version", Label: "Version", Type: TString, Expr: "v.version"},
			{ID: "cve", Label: "CVE", Type: TString, Expr: "v.cve"},
			{ID: "title", Label: "Title", Type: TString, Expr: "v.title"},
			{ID: "reported_at", Label: "Reported", Type: TTime, Expr: "v.reported_at"},
			{ID: "kev", Label: "Known exploited (KEV)", Type: TBool, Expr: "(k.cve_id is not null)"},
			{ID: "kev_due", Label: "KEV due date", Type: TDate, Expr: "k.due_date"},
			{ID: "ransomware", Label: "Used in ransomware", Type: TBool, Expr: "coalesce(lower(k.known_ransomware) = 'known', false)"},
		},
		DefaultColumns: []string{"hostname", "product", "version", "cve", "kev", "kev_due"},
	},
	{
		ID:          "endpoint_approvals",
		Label:       "Endpoint approval requests",
		Description: "Requests people made from their device to go ahead with a blocked action. Who asked and their message are not included.",
		From: `approval_requests a
			left join devices d on d.tenant_id = a.tenant_id and d.id = a.device_id
			left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id`,
		TimeColumn: "requested_at",
		Columns: []Column{
			{ID: "requested_at", Label: "Requested", Type: TTime, Expr: "a.requested_at"},
			{ID: "status", Label: "Status", Type: TString, Expr: "a.status", Values: []string{"pending", "approved", "denied", "withdrawn"}},
			{ID: "pending", Label: "Pending", Type: TBool, Expr: "(a.status = 'pending')"},
			{ID: "channel", Label: "Channel", Type: TString, Expr: "a.channel"},
			{ID: "operation", Label: "Operation", Type: TString, Expr: "coalesce(a.operation, '')"},
			{ID: "hostname", Label: "Device", Type: TString, Expr: "coalesce(d.hostname, '')"},
			{ID: "device_group", Label: "Device group", Type: TString, Expr: deviceGroupExpr},
			{ID: "decided_at", Label: "Decided", Type: TTime, Expr: "a.decided_at"},
			{ID: "age_hours", Label: "Waiting (hours)", Type: TNumber, Expr: hoursBetween("a.requested_at", "coalesce(a.decided_at, now())")},
		},
		DefaultColumns: []string{"requested_at", "status", "channel", "operation", "hostname", "age_hours"},
	},
	{
		ID:          "change_approvals",
		Label:       "Change approvals",
		Description: "Sensitive console changes waiting for, or given, a second person's approval.",
		From:        `change_approvals c`,
		TimeColumn:  "requested_at",
		Columns: []Column{
			{ID: "action", Label: "Change", Type: TString, Expr: "c.action"},
			{ID: "status", Label: "Status", Type: TString, Expr: "c.status",
				Values: []string{"pending", "approved", "denied", "expired", "cancelled", "approved_apply_failed"}},
			{ID: "pending", Label: "Pending", Type: TBool, Expr: "(c.status = 'pending')"},
			{ID: "requested_at", Label: "Requested", Type: TTime, Expr: "c.requested_at"},
			{ID: "expires_at", Label: "Expires", Type: TTime, Expr: "c.expires_at"},
			{ID: "decided_at", Label: "Decided", Type: TTime, Expr: "c.decided_at"},
			{ID: "age_hours", Label: "Waiting (hours)", Type: TNumber, Expr: hoursBetween("c.requested_at", "coalesce(c.decided_at, now())")},
		},
		DefaultColumns: []string{"action", "status", "requested_at", "expires_at", "age_hours"},
	},
	{
		ID:          "patch_compliance_daily",
		Label:       "Patch compliance by day",
		Description: "The fleet's patch compliance as recorded each day.",
		From:        `patch_fleet_daily f`,
		TimeColumn:  "date",
		Columns: []Column{
			{ID: "date", Label: "Day", Type: TDate, Expr: "f.date"},
			{ID: "compliance_pct", Label: "Compliance %", Type: TNumber, Expr: "f.compliance_pct"},
			{ID: "total", Label: "Devices", Type: TNumber, Expr: "f.total"},
			{ID: "compliant", Label: "Compliant", Type: TNumber, Expr: "f.compliant"},
			{ID: "missing", Label: "Missing patches", Type: TNumber, Expr: "f.missing"},
			{ID: "updates_available", Label: "Updates available", Type: TNumber, Expr: "f.updates_available"},
			{ID: "restart_needed", Label: "Restart needed", Type: TNumber, Expr: "f.restart_needed"},
			{ID: "failed", Label: "Failed", Type: TNumber, Expr: "f.failed"},
			{ID: "offline", Label: "Offline", Type: TNumber, Expr: "f.offline"},
			{ID: "inventory_stale", Label: "Inventory stale", Type: TNumber, Expr: "f.inventory_stale"},
		},
		DefaultColumns: []string{"date", "compliance_pct", "total", "compliant", "missing", "restart_needed", "failed"},
	},
}

// missingUpdatesProvider flattens the patch control plane's per-device
// state into one row per (device, missing approved patch), as parallel
// arrays for the dataset's unnest. Using PatchState, not a second SQL
// rendering of the rules, keeps this report and the Patches page from ever
// disagreeing on what "missing" means.
func missingUpdatesProvider(ctx context.Context, s *Service, tenantID uuid.UUID) ([]any, error) {
	cols := make([][]string, 7)
	var kev []bool
	src := s.patchSource()
	if src != nil {
		st, err := src.PatchState(ctx, tenantID, "")
		if err != nil {
			return nil, err
		}
		type pkgInfo struct {
			title, severity string
			kev             bool
		}
		pkgs := map[string]pkgInfo{}
		for _, u := range st.Updates {
			pkgs[u.PackageID] = pkgInfo{title: u.Title, severity: strings.ToLower(u.Severity), kev: len(u.KEV) > 0}
		}
		for _, d := range st.Devices {
			groups := append([]string(nil), d.Groups...)
			sort.Strings(groups)
			group := strings.Join(groups, ", ")
			for _, pkg := range d.Missing {
				info := pkgs[pkg]
				title := info.title
				if title == "" {
					title = pkg
				}
				for i, v := range []string{d.Hostname, d.OS, group, d.State, pkg, title, info.severity} {
					cols[i] = append(cols[i], v)
				}
				kev = append(kev, info.kev)
			}
		}
	}
	out := make([]any, 0, 8)
	for _, c := range cols {
		if c == nil {
			c = []string{}
		}
		out = append(out, c)
	}
	if kev == nil {
		kev = []bool{}
	}
	return append(out, kev), nil
}
