package reports

// The built-in reports: six for executives, ten for the people who run the
// fleet. Each is only a set of Specs over the registry, so a built-in report
// is held to exactly the rules a custom one is, and the builder can open any
// of its sections as a starting point.

// Report kinds.
const (
	KindExecutive   = "executive"
	KindOperational = "operational"
)

// Metric is one summary figure: a spec with a single summary and no
// grouping. Snapshot metrics describe the state now and are not narrowed by
// the period, so they are not compared with the previous one.
type Metric struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Spec     Spec   `json:"spec"`
	Snapshot bool   `json:"snapshot,omitempty"`
	// Better says which way is good news: "up", "down" or "" (neither).
	Better string `json:"better,omitempty"`
	Unit   string `json:"unit,omitempty"`
}

// Section is one table (and chart) of a report.
type Section struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Spec     Spec   `json:"spec"`
	Snapshot bool   `json:"snapshot,omitempty"`
}

// Builtin is one built-in report.
type Builtin struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Metrics     []Metric  `json:"metrics"`
	Sections    []Section `json:"sections"`
}

func f(column, op string, value any) Filter { return Filter{Column: column, Op: op, Value: value} }

func count(ds string, filters ...Filter) Spec {
	return Spec{Dataset: ds, Filters: filters, Aggregates: []Aggregate{{Fn: "count"}}}
}

func agg(ds, fn, column string, filters ...Filter) Spec {
	return Spec{Dataset: ds, Filters: filters, Aggregates: []Aggregate{{Fn: fn, Column: column}}}
}

var (
	liveDevice   = f("retired", "is_false", nil)
	openIncident = f("is_open", "is_true", nil)
	violation    = f("violation", "is_true", nil)
	installDone  = f("outcome", "is_true", nil)
	highSev      = f("severity", "in", []any{"critical", "high"})
)

var builtins = []Builtin{
	// --- Executive ---------------------------------------------------------------
	{
		ID: "posture", Kind: KindExecutive, Title: "Security posture",
		Description: "Where the fleet stands: coverage, patching, exposure and incidents, against the previous period.",
		Metrics: []Metric{
			{ID: "devices", Label: "Devices enrolled", Spec: count("devices", liveDevice), Snapshot: true, Better: "up"},
			{ID: "online", Label: "Seen in the last 24 hours", Spec: agg("devices", "pct_true", "online", liveDevice),
				Snapshot: true, Better: "up", Unit: "%"},
			{ID: "patch_compliance", Label: "Patch compliance (average)", Spec: agg("patch_compliance_daily", "avg", "compliance_pct"),
				Better: "up", Unit: "%"},
			{ID: "incidents", Label: "Incidents opened", Spec: count("incidents"), Better: "down"},
			{ID: "high_incidents", Label: "High-severity incidents opened", Spec: count("incidents", highSev), Better: "down"},
			{ID: "violations", Label: "Policy violations", Spec: count("dlp_events", violation), Better: "down"},
			{ID: "kev", Label: "Known-exploited vulnerabilities open", Spec: count("vulnerabilities", f("kev", "is_true", nil)),
				Snapshot: true, Better: "down"},
		},
		Sections: []Section{
			{ID: "compliance_trend", Title: "Patch compliance by day", Spec: Spec{Dataset: "patch_compliance_daily",
				GroupBy: []string{"date"}, Aggregates: []Aggregate{{Fn: "avg", Column: "compliance_pct"}}, Chart: "line"}},
			{ID: "incidents_by_severity", Title: "Incidents opened, by severity", Spec: Spec{Dataset: "incidents",
				GroupBy: []string{"severity"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "bar"}},
		},
	},
	{
		ID: "incident_trends", Kind: KindExecutive, Title: "Incident trends",
		Description: "How many incidents were opened, how serious they were and where they came from.",
		Metrics: []Metric{
			{ID: "opened", Label: "Incidents opened", Spec: count("incidents"), Better: "down"},
			{ID: "high", Label: "High or critical", Spec: count("incidents", highSev), Better: "down"},
			{ID: "avg_risk", Label: "Average risk score", Spec: agg("incidents", "avg", "risk_score"), Better: "down"},
			{ID: "false_positive", Label: "Closed as false positive", Spec: count("incidents", f("resolution", "eq", "false_positive")), Better: "down"},
		},
		Sections: []Section{
			{ID: "by_day", Title: "Incidents opened by day", Spec: Spec{Dataset: "incidents",
				GroupBy: []string{"opened_on"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "line"}},
			{ID: "by_channel", Title: "By channel", Spec: Spec{Dataset: "incidents",
				GroupBy: []string{"channel"}, Aggregates: []Aggregate{{Fn: "count"}, {Fn: "avg", Column: "risk_score"}}, Chart: "bar"}},
			{ID: "by_policy", Title: "By policy", Spec: Spec{Dataset: "incidents",
				GroupBy: []string{"policy"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "bar", Limit: 20}},
		},
	},
	{
		ID: "patch_compliance", Kind: KindExecutive, Title: "Patch compliance",
		Description: "How well patched the fleet was, how installs went, and what is still missing.",
		Metrics: []Metric{
			{ID: "compliance", Label: "Patch compliance (average)", Spec: agg("patch_compliance_daily", "avg", "compliance_pct"),
				Better: "up", Unit: "%"},
			{ID: "installs", Label: "Installs finished", Spec: count("patch_installs", installDone), Better: "up"},
			{ID: "success_rate", Label: "Install success rate", Spec: agg("patch_installs", "pct_true", "succeeded", installDone),
				Better: "up", Unit: "%"},
			{ID: "missing", Label: "Missing approved patches", Spec: count("missing_updates"), Snapshot: true, Better: "down"},
		},
		Sections: []Section{
			{ID: "trend", Title: "Compliance by day", Spec: Spec{Dataset: "patch_compliance_daily",
				GroupBy: []string{"date"}, Aggregates: []Aggregate{{Fn: "avg", Column: "compliance_pct"}, {Fn: "avg", Column: "missing"}},
				Chart: "line"}},
			{ID: "missing_by_update", Title: "Most-missed updates", Snapshot: true, Spec: Spec{Dataset: "missing_updates",
				GroupBy: []string{"title", "severity"}, Aggregates: []Aggregate{{Fn: "count_distinct", Column: "hostname"}},
				Chart: "bar", Limit: 20}},
		},
	},
	{
		ID: "vulnerability_exposure", Kind: KindExecutive, Title: "Vulnerability exposure",
		Description: "Vulnerable software on devices now, and how much of it is known to be exploited.",
		Metrics: []Metric{
			{ID: "findings", Label: "Open findings", Spec: count("vulnerabilities"), Snapshot: true, Better: "down"},
			{ID: "cves", Label: "Distinct CVEs", Spec: agg("vulnerabilities", "count_distinct", "cve"), Snapshot: true, Better: "down"},
			{ID: "kev", Label: "Known-exploited findings", Spec: count("vulnerabilities", f("kev", "is_true", nil)), Snapshot: true, Better: "down"},
			{ID: "devices", Label: "Devices exposed", Spec: agg("vulnerabilities", "count_distinct", "hostname"), Snapshot: true, Better: "down"},
			{ID: "new", Label: "Findings first reported in the period", Spec: Spec{Dataset: "vulnerabilities",
				PeriodColumn: "reported_at", Aggregates: []Aggregate{{Fn: "count"}}}, Better: "down"},
		},
		Sections: []Section{
			{ID: "top_cves", Title: "CVEs on the most devices", Snapshot: true, Spec: Spec{Dataset: "vulnerabilities",
				GroupBy: []string{"cve", "kev"}, Aggregates: []Aggregate{{Fn: "count_distinct", Column: "hostname"}}, Chart: "bar", Limit: 20}},
			{ID: "kev_list", Title: "Known-exploited findings", Snapshot: true, Spec: Spec{Dataset: "vulnerabilities",
				Columns: []string{"hostname", "device_group", "product", "version", "cve", "kev_due", "ransomware"},
				Filters: []Filter{f("kev", "is_true", nil)}, Sort: []Sort{{Key: "kev_due"}}}},
		},
	},
	{
		ID: "department_risk", Kind: KindExecutive, Title: "Department risk",
		Description: "Incidents and violations by device group. The product records no department for a person, so the device group stands in for one.",
		Metrics: []Metric{
			{ID: "incidents", Label: "Incidents opened", Spec: count("incidents"), Better: "down"},
			{ID: "violations", Label: "Policy violations", Spec: count("dlp_events", violation), Better: "down"},
			{ID: "groups", Label: "Groups with incidents", Spec: agg("incidents", "count_distinct", "device_group"), Better: "down"},
		},
		Sections: []Section{
			{ID: "incidents_by_group", Title: "Incidents by device group", Spec: Spec{Dataset: "incidents",
				GroupBy: []string{"device_group"}, Aggregates: []Aggregate{{Fn: "count"}, {Fn: "avg", Column: "risk_score"},
					{Fn: "pct_true", Column: "sla_breached"}}, Chart: "bar"}},
			{ID: "violations_by_group", Title: "Policy violations by device group", Spec: Spec{Dataset: "dlp_events",
				Filters: []Filter{violation}, GroupBy: []string{"device_group"},
				Aggregates: []Aggregate{{Fn: "count"}, {Fn: "avg", Column: "risk_score"}}, Chart: "bar"}},
		},
	},
	{
		ID: "remediation_performance", Kind: KindExecutive, Title: "Remediation performance",
		Description: "How quickly incidents were resolved and patches installed, against the SLA.",
		Metrics: []Metric{
			{ID: "resolved", Label: "Incidents resolved", Spec: Spec{Dataset: "incidents", PeriodColumn: "resolved_at",
				Aggregates: []Aggregate{{Fn: "count"}}}, Better: "up"},
			{ID: "mttr", Label: "Average hours to resolve", Spec: Spec{Dataset: "incidents", PeriodColumn: "resolved_at",
				Aggregates: []Aggregate{{Fn: "avg", Column: "hours_to_resolve"}}}, Better: "down"},
			{ID: "past_sla", Label: "Resolved past their SLA", Spec: Spec{Dataset: "incidents", PeriodColumn: "resolved_at",
				Filters: []Filter{f("sla_due_at", "not_null", nil)}, Aggregates: []Aggregate{{Fn: "pct_true", Column: "sla_breached"}}},
				Better: "down", Unit: "%"},
			{ID: "install_success", Label: "Install success rate", Spec: agg("patch_installs", "pct_true", "succeeded", installDone),
				Better: "up", Unit: "%"},
		},
		Sections: []Section{
			{ID: "mttr_by_severity", Title: "Time to resolve by severity", Spec: Spec{Dataset: "incidents", PeriodColumn: "resolved_at",
				GroupBy: []string{"severity"}, Aggregates: []Aggregate{{Fn: "count"}, {Fn: "avg", Column: "hours_to_resolve"},
					{Fn: "pct_true", Column: "sla_breached"}}, Chart: "bar"}},
			{ID: "resolved_by_day", Title: "Incidents resolved by day", Spec: Spec{Dataset: "incidents", PeriodColumn: "resolved_at",
				GroupBy: []string{"resolved_on"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "line"}},
		},
	},

	// --- Operational ---------------------------------------------------------------
	{
		ID: "inventory", Kind: KindOperational, Title: "Device inventory",
		Description: "Every live device, what it runs and when it was last seen.",
		Metrics: []Metric{
			{ID: "devices", Label: "Devices", Spec: count("devices", liveDevice), Snapshot: true},
			{ID: "enrolled", Label: "Enrolled in the period", Spec: Spec{Dataset: "devices", PeriodColumn: "enrolled_at",
				Filters: []Filter{liveDevice}, Aggregates: []Aggregate{{Fn: "count"}}}, Better: "up"},
		},
		Sections: []Section{
			{ID: "by_os", Title: "By operating system", Snapshot: true, Spec: Spec{Dataset: "devices", Filters: []Filter{liveDevice},
				GroupBy: []string{"os"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "pie"}},
			{ID: "devices", Title: "Devices", Snapshot: true, Spec: Spec{Dataset: "devices", Filters: []Filter{liveDevice},
				Columns: []string{"hostname", "os", "os_version", "agent_version", "device_group", "mode", "enrolled_at", "last_seen_at"},
				Sort:    []Sort{{Key: "hostname"}}}},
		},
	},
	{
		ID: "agent_health", Kind: KindOperational, Title: "Agent health",
		Description: "Devices whose agent is silent, crashing, slow or holding events it cannot send.",
		Metrics: []Metric{
			{ID: "silent", Label: "Not seen for 24 hours", Spec: count("devices", liveDevice, f("online", "is_false", nil)),
				Snapshot: true, Better: "down"},
			{ID: "crashing", Label: "Agent has crashed", Spec: count("devices", liveDevice, f("health_crashes", "gt", 0.0)),
				Snapshot: true, Better: "down"},
			{ID: "blocked", Label: "Event spool blocked", Spec: count("devices", liveDevice, f("health_spool_blocked", "is_true", nil)),
				Snapshot: true, Better: "down"},
		},
		Sections: []Section{
			{ID: "devices", Title: "Device health", Snapshot: true, Spec: Spec{Dataset: "devices", Filters: []Filter{liveDevice},
				Columns: []string{"hostname", "agent_version", "online", "hours_since_seen", "health_crashes",
					"health_verdict_timeouts", "health_cpu_percent", "health_memory_mb", "health_spool_depth", "health_spool_blocked"},
				Sort: []Sort{{Key: "health_crashes", Desc: true}, {Key: "hours_since_seen", Desc: true}}}},
			{ID: "by_version", Title: "Agent versions", Snapshot: true, Spec: Spec{Dataset: "devices", Filters: []Filter{liveDevice},
				GroupBy: []string{"agent_version"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "bar"}},
		},
	},
	{
		ID: "deployment_status", Kind: KindOperational, Title: "Deployment status",
		Description: "Patch deployments created in the period and how far each has got.",
		Metrics: []Metric{
			{ID: "deployments", Label: "Deployments created", Spec: count("patch_deployments")},
			{ID: "targets", Label: "Devices targeted", Spec: agg("patch_deployments", "sum", "targets")},
			{ID: "failed", Label: "Failed installs", Spec: agg("patch_deployments", "sum", "failed"), Better: "down"},
		},
		Sections: []Section{
			{ID: "by_state", Title: "By state", Spec: Spec{Dataset: "patch_deployments", GroupBy: []string{"state"},
				Aggregates: []Aggregate{{Fn: "count"}}, Chart: "bar"}},
			{ID: "deployments", Title: "Deployments", Spec: Spec{Dataset: "patch_deployments"}},
		},
	},
	{
		ID: "install_failures", Kind: KindOperational, Title: "Install failures",
		Description: "Patch installs that failed in the period, and on which devices.",
		Metrics: []Metric{
			{ID: "failures", Label: "Failed installs", Spec: count("patch_installs", f("failed", "is_true", nil)), Better: "down"},
			{ID: "devices", Label: "Devices with a failure", Spec: agg("patch_installs", "count_distinct", "hostname", f("failed", "is_true", nil)), Better: "down"},
		},
		Sections: []Section{
			{ID: "by_package", Title: "Failures by package", Spec: Spec{Dataset: "patch_installs", Filters: []Filter{f("failed", "is_true", nil)},
				GroupBy: []string{"package_id"}, Aggregates: []Aggregate{{Fn: "count"}, {Fn: "count_distinct", Column: "hostname"}}, Chart: "bar"}},
			{ID: "failures", Title: "Failures", Spec: Spec{Dataset: "patch_installs", Filters: []Filter{f("failed", "is_true", nil)},
				Columns: []string{"reported_at", "hostname", "os", "package_id", "deployment_id", "exit_code", "detail"}}},
		},
	},
	{
		ID: "missing_updates", Kind: KindOperational, Title: "Missing updates",
		Description: "Approved patches devices are still missing, as the Patches page counts them.",
		Metrics: []Metric{
			{ID: "missing", Label: "Missing patches", Spec: count("missing_updates"), Snapshot: true, Better: "down"},
			{ID: "devices", Label: "Devices missing a patch", Spec: agg("missing_updates", "count_distinct", "hostname"), Snapshot: true, Better: "down"},
			{ID: "kev", Label: "Missing a known-exploited fix", Spec: count("missing_updates", f("kev", "is_true", nil)), Snapshot: true, Better: "down"},
		},
		Sections: []Section{
			{ID: "by_severity", Title: "By severity", Snapshot: true, Spec: Spec{Dataset: "missing_updates", GroupBy: []string{"severity"},
				Aggregates: []Aggregate{{Fn: "count"}}, Chart: "pie"}},
			{ID: "list", Title: "Missing updates", Snapshot: true, Spec: Spec{Dataset: "missing_updates",
				Sort: []Sort{{Key: "kev", Desc: true}, {Key: "hostname"}}}},
		},
	},
	{
		ID: "pending_reboots", Kind: KindOperational, Title: "Pending restarts",
		Description: "Devices that need a restart for an installed patch to take effect.",
		Metrics: []Metric{
			{ID: "pending", Label: "Restart pending", Spec: count("patch_endpoints", f("reboot_pending", "is_true", nil)), Snapshot: true, Better: "down"},
		},
		Sections: []Section{
			{ID: "devices", Title: "Devices waiting for a restart", Snapshot: true, Spec: Spec{Dataset: "patch_endpoints",
				Filters: []Filter{f("reboot_pending", "is_true", nil)},
				Columns: []string{"hostname", "os", "groups", "site", "criticality", "reboot_requested_at", "last_seen"},
				Sort:    []Sort{{Key: "reboot_requested_at"}}}},
		},
	},
	{
		ID: "dlp_violations", Kind: KindOperational, Title: "DLP violations",
		Description: "Events where a policy warned, asked, blocked or protected, by channel and policy.",
		Metrics: []Metric{
			{ID: "violations", Label: "Violations", Spec: count("dlp_events", violation), Better: "down"},
			{ID: "blocked", Label: "Blocked", Spec: count("dlp_events", f("verdict", "eq", "block"))},
			{ID: "devices", Label: "Devices involved", Spec: agg("dlp_events", "count_distinct", "hostname", violation), Better: "down"},
		},
		Sections: []Section{
			{ID: "by_channel", Title: "By channel", Spec: Spec{Dataset: "dlp_events", Filters: []Filter{violation},
				GroupBy: []string{"channel", "verdict"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "bar"}},
			{ID: "by_policy", Title: "By policy", Spec: Spec{Dataset: "dlp_events", Filters: []Filter{violation},
				GroupBy: []string{"policy"}, Aggregates: []Aggregate{{Fn: "count"}, {Fn: "avg", Column: "risk_score"}}, Chart: "bar", Limit: 25}},
			{ID: "events", Title: "Violations", Spec: Spec{Dataset: "dlp_events", Filters: []Filter{violation}, Limit: 1000}},
		},
	},
	{
		ID: "open_incidents", Kind: KindOperational, Title: "Open incidents",
		Description: "Incidents not yet resolved or closed, oldest first, with their SLA.",
		Metrics: []Metric{
			{ID: "open", Label: "Open incidents", Spec: count("incidents", openIncident), Snapshot: true, Better: "down"},
			{ID: "overdue", Label: "Past their SLA", Spec: count("incidents", openIncident, f("sla_breached", "is_true", nil)), Snapshot: true, Better: "down"},
			{ID: "unassigned", Label: "Unassigned", Spec: count("incidents", openIncident, f("assigned", "is_false", nil)), Snapshot: true, Better: "down"},
		},
		Sections: []Section{
			{ID: "by_status", Title: "By status", Snapshot: true, Spec: Spec{Dataset: "incidents", Filters: []Filter{openIncident},
				GroupBy: []string{"status"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "bar"}},
			{ID: "list", Title: "Open incidents", Snapshot: true, Spec: Spec{Dataset: "incidents", Filters: []Filter{openIncident},
				Columns: []string{"number", "severity", "status", "channel", "hostname", "policy", "created_at", "sla_due_at", "sla_breached", "assigned"},
				Sort:    []Sort{{Key: "created_at"}}}},
		},
	},
	{
		ID: "approval_backlog", Kind: KindOperational, Title: "Approval backlog",
		Description: "Requests waiting for a decision: people's requests from their devices, and console changes waiting for a second person.",
		Metrics: []Metric{
			{ID: "endpoint", Label: "Endpoint requests pending", Spec: count("endpoint_approvals", f("pending", "is_true", nil)), Snapshot: true, Better: "down"},
			{ID: "change", Label: "Change approvals pending", Spec: count("change_approvals", f("pending", "is_true", nil)), Snapshot: true, Better: "down"},
			{ID: "oldest", Label: "Oldest endpoint request (hours)", Spec: agg("endpoint_approvals", "max", "age_hours", f("pending", "is_true", nil)),
				Snapshot: true, Better: "down"},
			{ID: "decided", Label: "Endpoint requests decided in the period", Spec: Spec{Dataset: "endpoint_approvals", PeriodColumn: "decided_at",
				Aggregates: []Aggregate{{Fn: "count"}}}, Better: "up"},
		},
		Sections: []Section{
			{ID: "endpoint", Title: "Endpoint requests pending", Snapshot: true, Spec: Spec{Dataset: "endpoint_approvals",
				Filters: []Filter{f("pending", "is_true", nil)}, Sort: []Sort{{Key: "requested_at"}}}},
			{ID: "change", Title: "Change approvals pending", Snapshot: true, Spec: Spec{Dataset: "change_approvals",
				Filters: []Filter{f("pending", "is_true", nil)}, Sort: []Sort{{Key: "requested_at"}}}},
		},
	},
	{
		ID: "sla_breaches", Kind: KindOperational, Title: "SLA breaches",
		Description: "Incidents opened in the period that went past their SLA before being resolved.",
		Metrics: []Metric{
			{ID: "breaches", Label: "SLA breaches", Spec: count("incidents", f("sla_breached", "is_true", nil)), Better: "down"},
			{ID: "rate", Label: "Share of incidents breached", Spec: agg("incidents", "pct_true", "sla_breached", f("sla_due_at", "not_null", nil)),
				Better: "down", Unit: "%"},
		},
		Sections: []Section{
			{ID: "by_severity", Title: "By severity", Spec: Spec{Dataset: "incidents", Filters: []Filter{f("sla_breached", "is_true", nil)},
				GroupBy: []string{"severity"}, Aggregates: []Aggregate{{Fn: "count"}}, Chart: "bar"}},
			{ID: "list", Title: "Breached incidents", Spec: Spec{Dataset: "incidents", Filters: []Filter{f("sla_breached", "is_true", nil)},
				Columns: []string{"number", "severity", "status", "channel", "hostname", "created_at", "sla_due_at", "resolved_at", "hours_to_resolve"}}},
		},
	},
}

// Builtins lists the built-in reports.
func Builtins() []Builtin { return builtins }

// LookupBuiltin returns the built-in report with this id.
func LookupBuiltin(id string) (Builtin, bool) {
	for _, b := range builtins {
		if b.ID == id {
			return b, true
		}
	}
	return Builtin{}, false
}
