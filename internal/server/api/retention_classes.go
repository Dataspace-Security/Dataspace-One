package api

import (
	"github.com/dataspace-security/dssone/internal/server/maintenance"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// retentionClass is one kind of data on the retention settings page: how
// long it is kept, the plan's cap, and what the tenant has set. Every class
// the product holds about people or their activity is listed, including the
// ones nobody can change, because a settings page that lists three classes
// invites the reader to assume it lists all of them.
type retentionClass struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	// Field names the PUT /api/v1/retention field that sets this class;
	// absent when the class is not configurable.
	Field string `json:"field,omitempty"`
	// SetDays is what the tenant chose, nil when it never chose (the shipped
	// default applies) or the class is not configurable.
	SetDays *int `json:"set_days"`
	// DefaultDays is the shipped value; nil means kept indefinitely.
	DefaultDays *int `json:"default_days"`
	// EffectiveDays is what the sweep applies after the plan cap; nil means
	// kept indefinitely.
	EffectiveDays *int `json:"effective_days"`
	// PlanCapDays is the plan's cap on this class, 0 for none.
	PlanCapDays int    `json:"plan_cap_days"`
	MinDays     int    `json:"min_days,omitempty"`
	MaxDays     int    `json:"max_days,omitempty"`
	Note        string `json:"note"`
}

func days(n int) *int { return &n }

// retentionClasses describes every class for one tenant. stored is the
// tenant's row (or the defaults with Default set), capDays the plan's cap.
func retentionClasses(stored store.RetentionSettings, capDays int) []retentionClass {
	effective := retention.CapToPlan(stored, capDays)
	set := func(v int) *int {
		if stored.Default {
			return nil
		}
		return days(v)
	}
	d := retention.Defaults
	escalationDays := int(maintenance.EscalationHistory.Hours() / 24)
	packDays := int(reportpack.Retention.Hours() / 24)

	return []retentionClass{
		{
			Key: "events", Label: "Policy events",
			Description: "The record that a policy matched: who, when, which device, channel and destination, how many matches.",
			Field:       "event_days", SetDays: set(stored.EventDays), DefaultDays: days(d.EventDays),
			EffectiveDays: days(effective.EventDays), PlanCapDays: capDays,
			MinDays: retention.MinEventDays, MaxDays: retention.MaxDays,
			Note: "Deleted by whole month where possible, otherwise oldest first, by the retention sweep.",
		},
		{
			Key: "evidence", Label: "Match evidence",
			Description: "The masked snippets around each match, stored encrypted on the event.",
			Field:       "evidence_days", SetDays: set(stored.EvidenceDays), DefaultDays: days(d.EvidenceDays),
			EffectiveDays: days(effective.EvidenceDays), PlanCapDays: capDays,
			MinDays: retention.MinEvidenceDays, MaxDays: retention.MaxDays,
			Note: "Cleared from the event before the event itself expires; never kept longer than events.",
		},
		{
			Key: "lake", Label: "Log lake copy",
			Description: "The cold copy of the event stream in object storage, when the log lake is enabled.",
			Field:       "lake_days", SetDays: set(stored.LakeDays), DefaultDays: days(d.LakeDays),
			EffectiveDays: days(effective.LakeDays), PlanCapDays: capDays,
			MinDays: retention.MinLakeDays, MaxDays: retention.MaxDays,
			Note: "Only applies when this deployment runs the log lake.",
		},
		{
			Key: "incidents", Label: "Incidents, notes and tags",
			Description: "Cases opened from events, with the analysts' notes and tags on them.",
			Field:       "incident_days", SetDays: set(stored.IncidentDays), DefaultDays: days(d.IncidentDays),
			EffectiveDays: days(effective.IncidentDays), PlanCapDays: 0,
			MinDays: retention.MinIncidentDays, MaxDays: retention.MaxDays,
			Note: "Never cut by the plan: an incident is the record a regulator asks for years later.",
		},
		{
			Key: "false_positive_reports", Label: "False-positive reports",
			Description: "Employees' \"this was wrong\" reports on a block or warning, with their comments.",
			DefaultDays: days(d.EventDays), EffectiveDays: days(effective.EventDays), PlanCapDays: capDays,
			Note: "Follow the policy-event window, so a comment never outlives the event it was about.",
		},
		{
			Key: "adaptive_escalations", Label: "Stricter-on-repeat blocks",
			Description: "Temporary blocks opened after repeated justified overrides of one rule.",
			DefaultDays: days(escalationDays), EffectiveDays: days(escalationDays),
			Note: "Removed a week after the block ends.",
		},
		{
			Key: "exception_requests", Label: "Exception requests and grants",
			Description: "Requests employees made for an exception, the decisions, and the time-boxed grants.",
			Note: "Kept for the life of the workspace as the record of who was allowed what. " +
				"Removed for one person by a data-subject erasure.",
		},
		{
			Key: "tamper_reports", Label: "Tamper reports",
			Description: "Reports from the agent that its settings or service were tampered with, or an uninstall was refused.",
			Note:        "Kept for the life of the workspace; the console can acknowledge one, never delete it.",
		},
		{
			Key: "report_packs", Label: "Compliance report packs",
			Description: "The PDFs generated under Reports, on demand or by a schedule.",
			DefaultDays: days(packDays), EffectiveDays: days(packDays),
			Note: "Kept three years, the usual inspection look-back, then deleted.",
		},
		{
			Key: "compliance_snapshots", Label: "Daily compliance snapshots",
			Description: "The once-a-day record of every control's status.",
			Note:        "Append-only and kept indefinitely: it is the only answer to \"how were you doing on 12 March\".",
		},
		{
			Key: "audit", Label: "Audit log",
			Description: "Every administrative action, including who viewed evidence.",
			Note: "Kept indefinitely. No application role can delete a row -- it is append-only and " +
				"hash-chained, so trimming it would break the verification it exists for.",
		},
	}
}
