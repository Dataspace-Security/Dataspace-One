package protocol

import "time"

// OS configuration the ops document carries: Windows Update for Business
// deferrals (PRD 7.5) and configuration baselines (PRD 7.20).
//
// Both ride in the signed ops document because both change the machine: the
// agent writes Windows Update policy values, and a baseline remediation
// changes a security setting. Neither is a patch (Rule 12): a baseline rule
// is a configuration check, its remediation a configuration change, and
// neither appears in the patch catalogue, its deployments or its compliance.

// WUfBPolicy is the Windows Update for Business deferral for one Windows
// device's fleet ring. The agent writes it to the documented Windows Update
// policy values and reads them back for its report. Nil in a document: the
// tenant has WUfB off, and the agent removes the values it wrote (only those).
type WUfBPolicy struct {
	// Ring names the device's fleet ring, for the report and the log.
	Ring string `json:"ring"`
	// QualityDeferralDays (0-30) and FeatureDeferralDays (0-365), the
	// limits Windows enforces.
	QualityDeferralDays int `json:"quality_deferral_days"`
	FeatureDeferralDays int `json:"feature_deferral_days"`
}

// BaselineReportPath is where an agent posts its baseline evaluation and
// what it did about remediation orders (POST BaselineReport).
const BaselineReportPath = "/api/agent/v1/baseline"

// Baseline rule results.
const (
	BaselinePass          = "pass"
	BaselineFail          = "fail"
	BaselineError         = "error"
	BaselineNotApplicable = "not_applicable"
)

// Baseline order actions and outcomes.
const (
	BaselineRemediate = "remediate"
	BaselineRollback  = "rollback"

	BaselineOrderApplied    = "applied"
	BaselineOrderFailed     = "failed"
	BaselineOrderRolledBack = "rolled_back"
	// BaselineOrderNotPossible: this rule has no remediation (or no rollback)
	// on this OS, or the device has nothing to roll back.
	BaselineOrderNotPossible = "not_possible"
)

// BaselineSettings is what a device checks and what it may change.
type BaselineSettings struct {
	// Rules are the enabled rules of every baseline that applies to this
	// device, for its OS. A rule id names a check in the agent's fixed
	// catalogue (internal/baseline); the server cannot send a command.
	Rules []BaselineRule `json:"rules"`
	// Orders are remediations (and rollbacks of them) an administrator
	// approved for this device and the device has not yet reported done.
	Orders []BaselineOrder `json:"orders,omitempty"`
	// IntervalMinutes is how often the device evaluates the rules.
	IntervalMinutes int `json:"interval_minutes"`
}

// BaselineRule is one check, with its threshold where it has one (a minimum
// password length, a screen-lock timeout in seconds).
type BaselineRule struct {
	ID    string `json:"id"`
	Value int    `json:"value,omitempty"`
}

// BaselineOrder is one approved change to one rule's setting on this device.
type BaselineOrder struct {
	ID         string    `json:"id"`
	RuleID     string    `json:"rule_id"`
	Action     string    `json:"action"` // remediate | rollback
	Value      int       `json:"value,omitempty"`
	ApprovedBy string    `json:"approved_by"`
	ApprovedAt time.Time `json:"approved_at"`
}

// BaselineReport is one evaluation and the orders acted on since the last.
type BaselineReport struct {
	Results []BaselineResult      `json:"results"`
	Orders  []BaselineOrderResult `json:"orders,omitempty"`
}

// BaselineResult is one rule's state on the device.
type BaselineResult struct {
	RuleID string `json:"rule_id"`
	Status string `json:"status"`
	// Observed is what the device read ("SMB1 enabled", "minlen 8").
	Observed  string    `json:"observed,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// BaselineOrderResult is what the device did about one order.
type BaselineOrderResult struct {
	OrderID string `json:"order_id"`
	RuleID  string `json:"rule_id"`
	State   string `json:"state"`
	Detail  string `json:"detail,omitempty"`
	// Previous is the setting before a remediation, which the device keeps
	// to roll it back; reported for the record.
	Previous string    `json:"previous,omitempty"`
	At       time.Time `json:"at"`
}
