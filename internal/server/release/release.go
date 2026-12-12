// Package release is the v2 release model's one view of a change on its way
// to the fleet (docs/V2_RELEASE_MODEL_PLAN.md, items 6 to 11).
//
// A Release wraps one of three things that already travel the five fleet
// rings: a policy bundle version (internal/server/rollout), an agent update
// (internal/server/agentupdate) or a patch deployment
// (internal/server/patch). It does not replace their engines. Each release
// type keeps promoting, holding and pausing through its own code; a Release
// is the shared record of its scope, the ring it has reached, its checks and
// who approved it, so the console can list, filter and act on all three in one
// place.
//
// This file is pure: no store, no network. The adapters in adapters.go turn
// each engine's own row into a Release.
package release

import "time"

// Type is what a release carries.
type Type string

const (
	TypePolicy Type = "policy"
	TypeAgent  Type = "agent"
	TypePatch  Type = "patch"
)

// ValidType reports whether t names a release type.
func ValidType(t Type) bool {
	switch t {
	case TypePolicy, TypeAgent, TypePatch:
		return true
	}
	return false
}

// Status is where a release stands, in one vocabulary for all three engines.
type Status string

const (
	// StatusRolling is moving through the rings.
	StatusRolling Status = "rolling"
	// StatusHeld is waiting for a person because a gate (impact or health)
	// stopped it widening.
	StatusHeld Status = "held"
	// StatusPaused is paused by a person; its soak clock stands still.
	StatusPaused Status = "paused"
	// StatusComplete has reached every ring.
	StatusComplete Status = "complete"
	// StatusStopped was halted, rolled back, or replaced by a newer release
	// before it finished.
	StatusStopped Status = "stopped"
)

// ValidStatus reports whether s names a status.
func ValidStatus(s Status) bool {
	switch s {
	case StatusRolling, StatusHeld, StatusPaused, StatusComplete, StatusStopped:
		return true
	}
	return false
}

// Active reports whether the release is still moving or waiting to move.
func (s Status) Active() bool {
	return s == StatusRolling || s == StatusHeld || s == StatusPaused
}

// RingNames are the five fleet rings, pilot to general, indexed by ring.
var RingNames = [...]string{"Pilot", "Canary", "Early", "Broad", "General"}

// MaxRing is the last ring, the whole fleet.
const MaxRing = len(RingNames) - 1

// RingName is the console's name for a ring, or "" outside the five.
func RingName(ring int) string {
	if ring < 0 || ring >= len(RingNames) {
		return ""
	}
	return RingNames[ring]
}

// Check is one named gate on a release and whether it currently passes.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// Approval is who signed a release off, for the two-person rule.
type Approval struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// ChartDataPoint is one ring's position on the release timeline chart.
type ChartDataPoint struct {
	Ring             int     `json:"ring"`
	RingName         string  `json:"ring_name"`
	EnteredAt        *string `json:"entered_at,omitempty"`
	LeftAt           *string `json:"left_at,omitempty"`
	Devices          int     `json:"devices"`
	DevicesOnVersion int     `json:"devices_on_version"`
	// FalsePositives is how many false-positive reports people made from
	// this ring since the release started (policy releases only).
	FalsePositives int `json:"false_positives,omitempty"`
	// Failed and NotBack are, for agent and patch releases, the ring's
	// devices that failed to take the change, and those that have neither
	// taken it nor failed (still pending, or gone quiet after restarting).
	Failed  int `json:"failed,omitempty"`
	NotBack int `json:"not_back,omitempty"`
}

// Release is one change travelling to the fleet.
type Release struct {
	// ID is the engine's own id (rollout, agent-update or deployment id),
	// prefixed by Type in the API so ids from different engines never clash.
	ID   string `json:"id"`
	Type Type   `json:"type"`
	// Title is what a person calls it: "Policy bundle v14", "Agent 2.4.1",
	// "Patch KB5034441".
	Title string `json:"title"`
	// Version is the bundle version or the agent version, when there is one.
	Version string `json:"version,omitempty"`
	// Scope names who it is for: "All devices" or a device group.
	Scope string `json:"scope"`
	// GroupID is the device group a policy release is scoped to, when it is
	// scoped to one.
	GroupID string `json:"group_id,omitempty"`
	Status  Status `json:"status"`
	// Ring is the ring reached (0 pilot to MaxRing general). RingName is its
	// name, for a client that does not carry the list.
	Ring     int    `json:"ring"`
	RingName string `json:"ring_name"`
	// Preset is the rollout speed it was started at.
	Preset Preset `json:"preset"`
	// Reason is the halt, hold or pause reason, when there is one.
	Reason     string     `json:"reason,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	RingSince  time.Time  `json:"ring_since"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Checks     []Check    `json:"checks,omitempty"`
	Approvals  []Approval `json:"approvals,omitempty"`
	StartedBy  string     `json:"started_by,omitempty"`
	// Actions are what a person can do to it now (see Allowed). Filled by
	// the API when it lists releases.
	Actions []Action `json:"actions,omitempty"`
	// ChartData is the per-ring timeline for the release-detail chart.
	ChartData []ChartDataPoint `json:"chart_data,omitempty"`
}
