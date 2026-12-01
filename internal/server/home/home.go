// Package home is the one place "is this device protected, and how is the
// fleet doing" is computed, so the Home page, the Devices page and the
// posture cards all read the same answer instead of each approximating it
// in the browser over the top-100 rows it happens to have.
//
// The computation here is pure: no database, no clock it does not hand in.
// The API handler (internal/server/api/home.go) gathers the facts -- each
// device's heartbeat, its scope's published bundle, the emergency stop, the
// summary counts -- and hands them to Compute, which returns every device's
// specific protection state and the fleet-level figures. Keeping the
// decision in one tested function is what makes the word "protected" mean
// the same thing on every screen, and lets a test pin down exactly which
// fact makes a device one state rather than another.
package home

import (
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/coverage"
	"github.com/google/uuid"
)

// CheckedInWithin is how long a device may go without checking in and still
// count as online: a day. That matches the coverage derivation's own
// default silence window (a device is not a gap until it has missed one),
// so Home and the Devices filter agree on "offline".
const CheckedInWithin = 24 * time.Hour

// Per-device protection states. Exactly one is reported per device, and the
// non-protected ones name the specific reason rather than a blanket green.
const (
	// Everything holds: online, has a live policy, set to enforce and its OS
	// can carry that out, and the emergency stop is off.
	StateProtected = "protected"
	// Not checked in within the window (or enrolled long ago without ever
	// reporting). Its last-known state is as old as its last heartbeat.
	StateOffline = "offline"
	// Online, but nothing published reaches its scope, or every policy is off.
	StateNoPolicies = "no_policies"
	// Has live policies but is set to monitor: it records what a policy would
	// do and blocks nothing. The right place to start; not a failure.
	StateMonitoringOnly = "monitoring_only"
	// Set to enforce, but its OS has no enforcement hook that exists yet, so
	// the blocking verdicts it is asked to carry out are recorded only.
	StateOSCantBlock = "os_cannot_block"
	// The tenant-wide kill switch is engaged: nothing blocks anywhere.
	StateEmergencyStop = "emergency_stop"
	// Removed with the uninstall code (the uninstall tombstone). Out of the
	// fleet: counted on its own, never in the live or protected figures.
	StateUninstalled = "uninstalled"
)

// Device is one device's facts as the computation needs them. The API
// handler fills these from the store; the tests fill them by hand.
type Device struct {
	ID       uuid.UUID
	Hostname string
	// OS is the runtime the agent reports (Go's runtime.GOOS: windows,
	// darwin, linux).
	OS string
	// Mode is the device's fleet setting: "enforce" or "monitor".
	Mode string
	// LastSeenAt is the last heartbeat; nil when the agent has never
	// reported. EnrolledAt is when it joined; the two together decide "online".
	LastSeenAt *time.Time
	EnrolledAt time.Time
	// HasPolicy is whether at least one live policy reaches this device's
	// scope: read from its scope's due bundle, so it is the policy the device
	// actually gets, not the newest published somewhere else.
	HasPolicy bool
	// Uninstalled is the uninstall tombstone: removed with the code.
	Uninstalled bool
	// Quarantined is set by the stale sweep (not seen for
	// maintenance.StaleAfter, 60 days). Such a device is also offline, and
	// stays in the fleet.
	Quarantined bool
}

// Input is every fact the answer depends on.
type Input struct {
	Devices []Device
	// EmergencyStop is the tenant-wide kill switch position.
	EmergencyStop bool
	// Now is the clock the "checked in within 24 hours" test runs against.
	Now time.Time
	// T4 fleet figures, read from the store's summary (the same query the
	// dashboard runs), so the Home cards never recompute them over a page of
	// rows in the browser.
	EventsEnforcedDay     int
	IncidentsOpen         int
	IncidentsOverdue      int
	IncidentsResolvedWeek int
	PoliciesEnabled       int
	BundleVersion         int64
}

// Counts is the fleet roll-up of the per-device states.
type Counts struct {
	Live int `json:"live"`
	// Protected is StateProtected: every condition of the definition holds.
	Protected int `json:"protected"`
	// Enforcing: live, has a live policy and set to enforce on an OS that can
	// actually block -- the live manifest x the device mode, minus the ones
	// their platform cannot carry out and the ones the emergency stop froze.
	Enforcing  int `json:"enforcing"`
	Monitoring int `json:"monitoring"`
	Offline    int `json:"offline"`
	// Quarantined is the offline devices the stale sweep quarantined (not seen
	// for 60 days). A subset of Offline, not an extra state: they stay in the
	// fleet and in Offline.
	Quarantined int `json:"quarantined"`
	// InEnforceMode is the live devices set to Enforce mode while the
	// emergency stop is off, whatever their OS can block or whether a policy
	// reaches them: the share of the fleet a policy in the Enforce stage is
	// actually carried out on, the posture's "Policies enforcing" scale.
	InEnforceMode int `json:"in_enforce_mode"`
	NoPolicies    int `json:"no_policies"`
	OSCantBlock   int `json:"os_cannot_block"`
	EmergencyStop int `json:"emergency_stop"`
	// Uninstalled devices are listed but are not part of Live, so they never
	// count against (or towards) the protected share.
	Uninstalled int `json:"uninstalled"`
	// Enrolled is every device still in the fleet -- live or offline, not
	// uninstalled -- and EnrolledMonitor how many of those are set to
	// monitor. Unlike Monitoring they count offline devices by their
	// setting, so "every device is in Monitor mode, nothing is blocked yet"
	// stays true while the whole fleet is offline.
	Enrolled        int `json:"enrolled"`
	EnrolledMonitor int `json:"enrolled_monitor"`
}

// Home is one tenant's picture of how protected it is.
type Home struct {
	Devices []DeviceState `json:"devices"`
	Counts  Counts        `json:"counts"`
	// EmergencyStop is the kill switch, returned so a screen can say why
	// every device is down at once rather than repeat it per row.
	EmergencyStop bool `json:"emergency_stop"`
	// The T4 figures, passed through so the cards and the tiles read one set.
	EventsEnforcedDay     int   `json:"events_enforced_day"`
	IncidentsOpen         int   `json:"incidents_open"`
	IncidentsOverdue      int   `json:"incidents_overdue"`
	IncidentsResolvedWeek int   `json:"incidents_resolved_week"`
	PoliciesEnabled       int   `json:"policies_enabled"`
	BundleVersion         int64 `json:"bundle_version"`
	// Pipeline is filled by the API from stored counters. Compute leaves it
	// empty; a zero here is "not loaded", not "the fleet is healthy".
	Pipeline *Pipeline `json:"pipeline,omitempty"`
}

// Pipeline is the quiet-failure picture the Overview tiles read. Every field
// is a row the server already stored: dropped dataset names on the newest
// bundle for each scope, shim timeouts and spool depth reported by devices,
// and whether this hour's ingest cap has already refused a batch.
type Pipeline struct {
	DatasetDropped  int   `json:"dataset_dropped"`
	VerdictTimeouts int64 `json:"verdict_timeouts"`
	// VerdictOverloads: fleet-wide, how many times a device's saturated
	// decision engine let an operation through without deciding it.
	VerdictOverloads int64 `json:"verdict_overloads"`
	SpoolDepth       int64 `json:"spool_depth"`
	SpoolingDevices  int   `json:"spooling_devices"`
	IngestSaturated  bool  `json:"ingest_saturated"`
}

// DeviceState is one device's specific protection state.
type DeviceState struct {
	ID       uuid.UUID `json:"id"`
	Hostname string    `json:"hostname"`
	// State is one of the State* constants.
	State string `json:"state"`
	// Reason is a plain-words sentence for the non-protected states: what is
	// missing and what fixes it. Empty for protected.
	Reason string `json:"reason,omitempty"`
}

// Compute returns the tenant's protection picture from its facts.
func Compute(in Input) Home {
	out := Home{
		Devices:               []DeviceState{},
		EmergencyStop:         in.EmergencyStop,
		EventsEnforcedDay:     in.EventsEnforcedDay,
		IncidentsOpen:         in.IncidentsOpen,
		IncidentsOverdue:      in.IncidentsOverdue,
		IncidentsResolvedWeek: in.IncidentsResolvedWeek,
		PoliciesEnabled:       in.PoliciesEnabled,
		BundleVersion:         in.BundleVersion,
	}
	for _, d := range in.Devices {
		state, reason := StateOf(d, in.EmergencyStop, in.Now)
		out.Devices = append(out.Devices, DeviceState{ID: d.ID, Hostname: d.Hostname, State: state, Reason: reason})
		if state != StateOffline && state != StateUninstalled && d.Mode == "enforce" && !in.EmergencyStop {
			out.Counts.InEnforceMode++
		}
		if !d.Uninstalled {
			out.Counts.Enrolled++
			if d.Mode != "enforce" {
				out.Counts.EnrolledMonitor++
			}
		}
		switch state {
		case StateProtected:
			out.Counts.Live++
			out.Counts.Protected++
			// Protected is the intersection: online, live policy, enforce mode
			// and an OS that can carry it out -- so every protected device is
			// also enforcing.
			out.Counts.Enforcing++
		case StateMonitoringOnly:
			out.Counts.Live++
			out.Counts.Monitoring++
		case StateOSCantBlock:
			out.Counts.Live++
			out.Counts.OSCantBlock++
		case StateNoPolicies:
			out.Counts.Live++
			out.Counts.NoPolicies++
		case StateEmergencyStop:
			out.Counts.Live++
			out.Counts.EmergencyStop++
		case StateUninstalled:
			out.Counts.Uninstalled++
		case StateOffline:
			out.Counts.Offline++
			if d.Quarantined {
				out.Counts.Quarantined++
			}
		}
	}
	return out
}

// isOnline is checked in within the window, or enrolled within it and not yet
// reporting. Mirrors coverage's "a fresh device is not silent yet".
func (d Device) isOnline(now time.Time) bool {
	if d.LastSeenAt != nil {
		return now.Sub(*d.LastSeenAt) <= CheckedInWithin
	}
	return now.Sub(d.EnrolledAt) <= CheckedInWithin
}

// StateOf decides one device's specific state, most fundamental reason first:
// a stale machine's policy and mode are facts about its last heartbeat, not
// the fleet's, and the kill switch outranks a per-device setting.
func StateOf(d Device, emergencyStop bool, now time.Time) (state, reason string) {
	switch {
	case d.Uninstalled:
		return StateUninstalled, "Removed with the uninstall code. It is no longer part of the fleet; re-enrol it to protect it again."
	case !d.isOnline(now):
		return StateOffline, "Not checked in within the last day, so everything shown about it is as old as its last heartbeat."
	case emergencyStop:
		return StateEmergencyStop, "The emergency stop is engaged: nothing is blocked anywhere, whatever a device is set to."
	case !d.HasPolicy:
		return StateNoPolicies, "No live policy reaches this device: nothing is being evaluated on it."
	case d.Mode != "enforce":
		return StateMonitoringOnly, "Set to monitor: it records what a policy would do and blocks nothing."
	default:
		if ok, _ := coverage.CanBlockOn(d.OS); !ok {
			return StateOSCantBlock, osBlockReason(d.OS)
		}
		return StateProtected, ""
	}
}

// osBlockReason names what the OS cannot do, in the console's words. The
// "can block" answer comes from coverage.CanBlockOn, so the state and the
// reason cannot drift apart.
func osBlockReason(os string) string {
	switch strings.ToLower(os) {
	case "darwin", "macos":
		return "macOS cannot block file or USB yet: the Endpoint Security extension is not shipped. Browser uploads and pastes are still stopped by the extension."
	case "windows":
		return "Windows cannot block USB or file operations yet: the minifilter driver is not built or signed. Browser uploads and pastes are still stopped by the extension."
	default:
		return "This OS cannot block the policy's channels yet."
	}
}

// Label is a state's console wording, the one every screen shows.
func Label(state string) string {
	switch state {
	case StateProtected:
		return "Protected"
	case StateUninstalled:
		return "Uninstalled"
	case StateOffline:
		return "Offline"
	case StateNoPolicies:
		return "No policies"
	case StateMonitoringOnly:
		return "Monitoring only"
	case StateOSCantBlock:
		return "OS can't block"
	case StateEmergencyStop:
		return "Emergency stop"
	}
	return state
}
