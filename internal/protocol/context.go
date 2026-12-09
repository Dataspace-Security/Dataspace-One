package protocol

import "time"

// Policy context (PRD 3.2) on the wire.
//
// DeviceContext travels from the server to one device inside its signed ops
// document (OpsSettings.Context): facts about the device and its users that
// the endpoint cannot know for itself. EventContext travels back on each
// event: the context facts the agent evaluated with, so the console's
// simulator replays a stored event under the conditions it was decided in
// rather than guessing them.

// DeviceContext is what the server says about one device for the context
// conditions. Every field is optional; an absent fact is unknown on the
// endpoint and satisfies no condition.
type DeviceContext struct {
	// Site is the device's site from its record; Country is that site's
	// country (ISO 3166-1 alpha-2) from the workspace's site list.
	Site    string `json:"site,omitempty"`
	Country string `json:"country,omitempty"`
	// UserRisk maps each user seen acting on this device (as the agent
	// reported them) to their risk band: low, medium, high or critical. Only
	// this device's users are listed. RiskKnown says the map was computed, so
	// a user missing from it is "low" rather than unknown.
	UserRisk  map[string]string `json:"user_risk,omitempty"`
	RiskKnown bool              `json:"risk_known,omitempty"`
	// Compliance has a flag per check the server has a fact for:
	// disk_encryption, agent_healthy, os_patched. A missing key is unknown.
	Compliance map[string]bool `json:"compliance,omitempty"`
	ComputedAt time.Time       `json:"computed_at,omitempty"`
}

// MaxContextUsers bounds DeviceContext.UserRisk: a device's own users, never
// a directory.
const MaxContextUsers = 64

// EventContext is the context an event's verdict was decided in. Absent on
// events from an agent older than the context conditions, which a replay
// treats as unknown.
type EventContext struct {
	// UTCOffsetMinutes is the device's offset from UTC at the time of the
	// event, so a replay reads the event's wall-clock time as the device did.
	UTCOffsetMinutes *int   `json:"utc_offset_minutes,omitempty"`
	CorporateNetwork *bool  `json:"corporate_network,omitempty"`
	Site             string `json:"site,omitempty"`
	Country          string `json:"country,omitempty"`
	UserRisk         string `json:"user_risk,omitempty"`
	// Compliance is the flags as the device held them.
	Compliance map[string]bool `json:"compliance,omitempty"`
	// FileOwner is the file's owner as the OS recorded it, when a policy
	// needed it.
	FileOwner string `json:"file_owner,omitempty"`
}

// Empty reports whether the context says nothing.
func (c *EventContext) Empty() bool {
	return c == nil || (c.UTCOffsetMinutes == nil && c.CorporateNetwork == nil && c.Site == "" &&
		c.Country == "" && c.UserRisk == "" && len(c.Compliance) == 0 && c.FileOwner == "")
}

// Label sources (Classification.Source).
const (
	LabelSourceContent   = "content"
	LabelSourceFloor     = "floor"
	LabelSourceRule      = "rule"
	LabelSourceInherited = "inherited"
)
