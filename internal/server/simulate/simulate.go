// Package simulate answers "what would this policy have done?" by replaying
// stored events through the real evaluator.
//
// The word "real" is the whole point. This uses policy.Evaluate, the same
// function the agent runs on the endpoint, over inputs rebuilt from events the
// agent actually reported. A simulator with its own approximation of the rules
// would eventually disagree with the endpoint, and the first time anyone found
// out would be when a file was blocked that the console said was fine.
package simulate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// MaxSamples is how many example events come back with a result. Enough to
// judge whether the matches look right; not so many that the response becomes
// a second copy of the event log.
const MaxSamples = 20

var ErrNoPolicy = errors.New("simulate: no policy to evaluate")

// Sample is one event a policy would have acted on.
type Sample struct {
	EventID    string    `json:"event_id"`
	OccurredAt time.Time `json:"occurred_at"`
	User       string    `json:"user,omitempty"`
	Channel    string    `json:"channel"`
	ObjectPath string    `json:"object_path,omitempty"`
	Label      string    `json:"label,omitempty"`
	// Actual is what was recorded when the event happened; Simulated is what
	// the candidate policy would do. The pair is the useful thing.
	Actual    string `json:"actual"`
	Simulated string `json:"simulated"`
}

// Result is what a simulation reports.
type Result struct {
	// Evaluated is how many stored events were replayed.
	Evaluated int `json:"evaluated"`
	// Available is how many exist in the window. When it exceeds Evaluated the
	// result is a sample, and the console says so rather than implying the
	// numbers are complete.
	Available int       `json:"available"`
	Since     time.Time `json:"since"`

	// Matched is how many events the candidate policy would act on at all.
	Matched int `json:"matched"`
	// ByVerdict counts what it would have done.
	ByVerdict map[string]int `json:"by_verdict"`
	// NewlyBlocked is the number that would be stopped but were not before --
	// the number an admin actually cares about before turning on enforcement.
	NewlyBlocked int `json:"newly_blocked"`
	// AffectedUsers and AffectedDevices size the blast radius.
	AffectedUsers   int `json:"affected_users"`
	AffectedDevices int `json:"affected_devices"`

	Samples []Sample `json:"samples"`

	// The breakdown (gap GA21). ByChannel counts matches per channel.
	ByChannel map[string]int `json:"by_channel"`
	// Devices are the devices with the most matches, most first, at most
	// MaxDevices of them, each with the device's mode and the person whose
	// activity matched most on it.
	Devices []DeviceMatches `json:"devices"`
	// EnforceMatched and MonitorMatched split Matched by the mode of the
	// device the event came from now; WouldStop is the blocking matches on
	// Enforce-mode devices (what would actually be stopped) and OnlyLogged
	// the blocking matches on Monitor-mode devices, which only log that they
	// would have been stopped.
	EnforceMatched int `json:"enforce_matched"`
	MonitorMatched int `json:"monitor_matched"`
	WouldStop      int `json:"would_stop"`
	OnlyLogged     int `json:"only_logged"`
}

// MaxDevices is how many devices a result lists.
const MaxDevices = 10

// DeviceMatches is one device's share of a simulation.
type DeviceMatches struct {
	DeviceID string `json:"device_id"`
	Hostname string `json:"hostname"`
	// Mode is the device's mode now: monitor or enforce.
	Mode    string `json:"mode"`
	User    string `json:"user,omitempty"`
	Matched int    `json:"matched"`
	// WouldStop is how many of them it would actually stop: blocking
	// matches, on an Enforce-mode device.
	WouldStop int `json:"would_stop"`
}

type Service struct {
	db  *store.DB
	now func() time.Time
}

func New(db *store.DB, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, now: now}
}

// Run replays recent events through a candidate policy.
//
// The candidate is evaluated alone, in a bundle of one, rather than in
// sequence with the tenant's other rules. That answers "what does this rule
// do", which is the question being asked while writing it. What the fleet
// would end up enforcing is the strictest match across the whole set, and
// RunBundle answers that separately.
func (s *Service) Run(ctx context.Context, tenantID uuid.UUID, candidate policy.Policy, window time.Duration) (Result, error) {
	if window <= 0 {
		window = store.ReplayWindow
	}
	candidate.Enabled = true
	if candidate.ID == "" {
		candidate.ID = "candidate"
	}

	policies := []policy.Policy{candidate}
	if err := bundle.ExpandDeviceGroups(ctx, s.db, tenantID, policies); err != nil {
		return Result{}, err
	}
	if err := bundle.ExpandDirectoryGroups(ctx, s.db, tenantID, policies); err != nil {
		return Result{}, err
	}
	if err := s.expandDestinationGroups(ctx, tenantID, policies); err != nil {
		return Result{}, err
	}

	return s.run(ctx, tenantID, &policy.Bundle{
		Version:        1,
		Policies:       policies,
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}, window)
}

// RunBundle replays events through the tenant's whole enabled policy set, which
// is what the fleet would actually enforce.
func (s *Service) RunBundle(ctx context.Context, tenantID uuid.UUID, window time.Duration) (Result, error) {
	if window <= 0 {
		window = store.ReplayWindow
	}

	stored, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return Result{}, fmt.Errorf("simulate: read policies: %w", err)
	}
	if len(stored) == 0 {
		return Result{}, ErrNoPolicy
	}

	compiled := make([]policy.Policy, 0, len(stored))
	deviceRules := map[string]policy.DeviceRule{}
	for _, p := range stored {
		var doc policy.PolicyDocument
		if err := decodeDocument(p.Document, &doc); err != nil {
			return Result{}, fmt.Errorf("simulate: policy %s is not decodable: %w", p.Name, err)
		}
		if doc.DeviceControl != nil {
			deviceRules[p.ID.String()] = *doc.DeviceControl
		}
		// At its stage, the way the bundle will carry it: a policy still in
		// simulate blocks nothing, and a preview that counted it as blocking
		// would warn about an effect the publish cannot have.
		compiled = append(compiled, policy.ApplyStage(policy.Policy{
			ID: p.ID.String(), Version: p.Version, Name: p.Name, Enabled: true,
			Severity: p.Severity, Order: p.Order,
			Match: doc.Match, Action: doc.Action, Exceptions: doc.Exceptions,
			ActiveFrom: doc.ActiveFrom, ActiveUntil: doc.ActiveUntil,
		}, policy.Stage(p.Stage)))
	}
	// Device-control precedence and device groups, exactly as a publish
	// compiles them (internal/server/bundle's compiledPolicies).
	policy.ApplyDeviceControlOrder(compiled, deviceRules)
	if err := bundle.ExpandDeviceGroups(ctx, s.db, tenantID, compiled); err != nil {
		return Result{}, err
	}
	if err := bundle.ExpandDirectoryGroups(ctx, s.db, tenantID, compiled); err != nil {
		return Result{}, err
	}
	if err := s.expandDestinationGroups(ctx, tenantID, compiled); err != nil {
		return Result{}, err
	}

	return s.run(ctx, tenantID, &policy.Bundle{
		Version:        1,
		Policies:       compiled,
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}, window)
}

func (s *Service) run(ctx context.Context, tenantID uuid.UUID, bundle *policy.Bundle, window time.Duration) (Result, error) {
	since := s.now().Add(-window)
	// Match people the way the publish will (signAndRoll carries the same
	// mapping), so a preview of a carve-out is not wider than the fleet's.
	if bundle.IdentityDomains == nil {
		domains, err := s.db.IdentityDomains(ctx, tenantID)
		if err != nil {
			return Result{}, fmt.Errorf("simulate: identity domains: %w", err)
		}
		bundle.IdentityDomains = domains
	}
	// Business hours, as a publish carries them (PRD 3.2). The network,
	// risk and compliance facts come from each stored event's own context.
	if bundle.BusinessHours == nil {
		pc, err := s.db.PolicyContextSettings(ctx, tenantID)
		if err != nil {
			return Result{}, fmt.Errorf("simulate: policy context: %w", err)
		}
		bundle.BusinessHours = pc.BusinessHours()
	}

	available, err := s.db.CountEventsSince(ctx, tenantID, since)
	if err != nil {
		return Result{}, fmt.Errorf("simulate: count events: %w", err)
	}

	events, err := s.db.ReplayEvents(ctx, tenantID, since, store.MaxReplayEvents)
	if err != nil {
		return Result{}, err
	}

	result := Result{
		Evaluated: len(events),
		Available: available,
		Since:     since,
		ByVerdict: map[string]int{},
		ByChannel: map[string]int{},
		Devices:   []DeviceMatches{},
	}

	fleet, err := s.db.ListDevices(ctx, tenantID)
	if err != nil {
		return Result{}, fmt.Errorf("simulate: read devices: %w", err)
	}
	known := make(map[uuid.UUID]store.Device, len(fleet))
	for _, d := range fleet {
		known[d.ID] = d
	}

	users := map[string]struct{}{}
	devices := map[uuid.UUID]struct{}{}
	perDevice := map[uuid.UUID]*DeviceMatches{}
	perDeviceUsers := map[uuid.UUID]map[string]int{}

	for _, event := range events {
		decision := policy.Evaluate(bundle, event.Input)
		if !decision.Matched {
			continue
		}

		verdict := string(decision.Verdict)
		result.Matched++
		result.ByVerdict[verdict]++

		if isBlocking(verdict) && !isBlocking(event.Actual) {
			result.NewlyBlocked++
		}
		if event.Input.User != "" {
			users[event.Input.User] = struct{}{}
		}
		devices[event.DeviceID] = struct{}{}

		result.ByChannel[string(event.Input.Channel)]++
		dev := known[event.DeviceID]
		enforce := dev.Mode == "enforce"
		blocking := isBlocking(verdict)
		switch {
		case enforce:
			result.EnforceMatched++
			if blocking {
				result.WouldStop++
			}
		default:
			result.MonitorMatched++
			if blocking {
				result.OnlyLogged++
			}
		}
		dm := perDevice[event.DeviceID]
		if dm == nil {
			mode := dev.Mode
			if mode == "" {
				mode = "monitor"
			}
			dm = &DeviceMatches{DeviceID: event.DeviceID.String(), Hostname: dev.Hostname, Mode: mode}
			perDevice[event.DeviceID] = dm
			perDeviceUsers[event.DeviceID] = map[string]int{}
		}
		dm.Matched++
		if enforce && blocking {
			dm.WouldStop++
		}
		if event.Input.User != "" {
			perDeviceUsers[event.DeviceID][event.Input.User]++
		}

		if len(result.Samples) < MaxSamples {
			result.Samples = append(result.Samples, Sample{
				EventID: event.EventID, OccurredAt: event.OccurredAt,
				User: event.Input.User, Channel: string(event.Input.Channel),
				ObjectPath: event.ObjectPath, Label: event.Input.Label,
				Actual: event.Actual, Simulated: verdict,
			})
		}
	}

	result.AffectedUsers = len(users)
	result.AffectedDevices = len(devices)

	for id, dm := range perDevice {
		best, bestN := "", 0
		for u, n := range perDeviceUsers[id] {
			if n > bestN || (n == bestN && u < best) {
				best, bestN = u, n
			}
		}
		dm.User = best
		result.Devices = append(result.Devices, *dm)
	}
	sort.Slice(result.Devices, func(i, j int) bool {
		a, b := result.Devices[i], result.Devices[j]
		if a.Matched != b.Matched {
			return a.Matched > b.Matched
		}
		return a.Hostname < b.Hostname
	})
	if len(result.Devices) > MaxDevices {
		result.Devices = result.Devices[:MaxDevices]
	}

	// Newest first, so the samples read like the event log the operator was
	// just looking at.
	sort.SliceStable(result.Samples, func(i, j int) bool {
		return result.Samples[i].OccurredAt.After(result.Samples[j].OccurredAt)
	})

	return result, nil
}

func decodeDocument(raw []byte, into *policy.PolicyDocument) error {
	return json.Unmarshal(raw, into)
}

// expandDestinationGroups inlines the tenant's destination groups into a set
// of compiled policies the same way the bundle service does at publish time
// (internal/server/bundle's groupsFor). A replay that skipped this would
// evaluate a rule that names a group against a selector whose group
// reference the evaluator cannot read, and report matches the fleet would
// never produce -- the simulator's one job is to agree with the endpoint.
func (s *Service) expandDestinationGroups(ctx context.Context, tenantID uuid.UUID, policies []policy.Policy) error {
	names := []string{}
	for _, p := range policies {
		for _, g := range policy.ReferencedDestinationGroups(p.Match) {
			names = append(names, g)
		}
	}
	if len(names) == 0 {
		return nil
	}
	specs, err := s.db.GroupSlugSpecs(ctx, tenantID, names)
	if err != nil {
		return fmt.Errorf("simulate: destination groups: %w", err)
	}
	for i := range policies {
		policy.ExpandDestinationInCondition(&policies[i].Match, specs)
	}
	return nil
}

func isBlocking(verdict string) bool {
	switch verdict {
	case string(policy.Block), string(policy.Quarantine):
		return true
	default:
		return false
	}
}
