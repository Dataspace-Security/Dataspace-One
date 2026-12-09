package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/coverage"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Device protection and coverage gaps (internal/server/coverage).
//
// Every route here reads facts an agent reports about itself and the policy
// the server sent it. None reads what anybody did on a machine. Open to every
// role, like the device list and the enforcement capability: a device that is
// not protected is not an administrative detail. Only the silent-hours setting
// is admin-only to change.

type protectionDevice struct {
	ID           uuid.UUID  `json:"id"`
	Hostname     string     `json:"hostname"`
	OS           string     `json:"os"`
	OSVersion    string     `json:"os_version,omitempty"`
	AgentVersion string     `json:"agent_version,omitempty"`
	GroupID      *uuid.UUID `json:"device_group_id,omitempty"`
	GroupName    string     `json:"device_group_name,omitempty"`
	Retired      bool       `json:"retired"`
	Quarantined  bool       `json:"quarantined"`
}

// protectionPolicy is the policy version on the device against what its scope
// has published.
type protectionPolicy struct {
	// Running is the bundle version the device last reported, 0 for none.
	Running int64 `json:"running"`
	// Due is the newest version the device's ring may have now; Latest is the
	// newest published for its scope. Due < Latest means a rollout has not
	// reached its ring yet.
	Due    int64 `json:"due"`
	Latest int64 `json:"latest"`
	// Scope names where the device gets policy: "All devices" or its group.
	Scope     string `json:"scope"`
	Inherited bool   `json:"inherited,omitempty"`
	Ring      int16  `json:"ring"`
	RingName  string `json:"ring_name"`
	// WaitingOnRing: a newer bundle exists for the scope and the rollout has
	// not reached this device's ring.
	WaitingOnRing bool         `json:"waiting_on_ring"`
	Rolling       *rollingInfo `json:"rolling,omitempty"`
}

type protectionEnforcement struct {
	Mode string `json:"mode"`
	// HookAttached is the shim, fanotify enforcer or extension-side hook the
	// agent reported attached.
	HookAttached bool `json:"hook_attached"`
	// CanBlock: set to enforce, hook attached, and the emergency stop off.
	CanBlock bool `json:"can_block"`
	// PlatformNote says what this OS cannot do at all, empty when nothing.
	PlatformNote  string `json:"platform_note,omitempty"`
	EmergencyStop bool   `json:"emergency_stop"`
}

type protectionExtension struct {
	Reporting bool `json:"reporting"`
	// Browsers the software inventory lists; InventoryReported says whether
	// there is an inventory to have listed them.
	Browsers          []string `json:"browsers"`
	InventoryReported bool     `json:"inventory_reported"`
	// Install is what the agent found set up for the extension: browsers
	// with a force-install policy and with the native host registered.
	// Absent when the agent has not reported it.
	Install *store.BrowserInstall `json:"install,omitempty"`
}

type protectionContent struct {
	Running      int  `json:"running"`
	Distributing int  `json:"distributing"`
	Rejected     bool `json:"rejected"`
}

type protectionHealth struct {
	// Reported is false for a device that has never sent a health report: the
	// numbers below are then defaults, not facts.
	Reported      bool       `json:"reported"`
	LastSeenAt    *time.Time `json:"last_seen_at"`
	EnrolledAt    time.Time  `json:"enrolled_at"`
	SpoolDepth    int        `json:"spool_depth"`
	SpoolBytes    int64      `json:"spool_bytes"`
	EventsDropped int64      `json:"events_dropped"`
	// SpoolBlocked: the agent refused the last event. The queued events are
	// still on disk.
	SpoolBlocked    bool  `json:"spool_blocked"`
	Crashes         int64 `json:"crashes"`
	VerdictTimeouts int64 `json:"verdict_timeouts"`
	// Loss counters (0403), cumulative since the agent started.
	EvalErrors         int64 `json:"eval_errors"`
	SpoolWriteFailures int64 `json:"spool_write_failures"`
	WatchOverflows     int64 `json:"watch_overflows"`
	VerdictFailOpen    int64 `json:"verdict_fail_open"`
	BrowserMissed      int64 `json:"browser_missed"`
	UserMode           bool  `json:"user_mode"`
	InsecureTransport  bool  `json:"insecure_transport"`
	// OCR is "available", "unavailable", or empty when the agent does not
	// report it.
	OCR string `json:"ocr,omitempty"`
	// SecurityProducts are the antivirus and EDR products the agent found
	// (Rule 22); absent until an agent that looks has reported.
	SecurityProducts []protocol.SecurityProduct `json:"security_products,omitempty"`
}

type protectionApplies struct {
	// BundleVersion is the bundle the list is read from: the one the device
	// runs, else the one it is due, else 0 when there is none.
	BundleVersion int64 `json:"bundle_version"`
	// Source is "running", "due" or "none".
	Source string `json:"source"`
	// ContentsRecorded is false when the bundle exists but what it contains
	// cannot be read; Policies is then empty rather than a guess.
	ContentsRecorded bool                     `json:"contents_recorded"`
	Scope            string                   `json:"scope"`
	Inherited        bool                     `json:"inherited,omitempty"`
	Policies         []coverage.AppliedPolicy `json:"policies"`
}

type protectionResponse struct {
	Device      protectionDevice      `json:"device"`
	Policy      protectionPolicy      `json:"policy"`
	Enforcement protectionEnforcement `json:"enforcement"`
	Extension   protectionExtension   `json:"extension"`
	Content     protectionContent     `json:"content"`
	Health      protectionHealth      `json:"health"`
	Gaps        []coverage.Gap        `json:"gaps"`
	SilentHours int                   `json:"silent_hours"`
	Applies     protectionApplies     `json:"applies"`
}

// handleDeviceProtection answers, for one device, "is it protected, what
// applies to it, and what do I fix".
func (s *Server) handleDeviceProtection(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	d, err := s.db.DeviceCoverageState(ctx, tenantID, deviceID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	settings, err := s.db.CoverageSettings(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	kill, err := s.db.Enforcement(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	latest, due, inherited, err := s.db.BundleVersionsForDevice(ctx, tenantID, d.DeviceGroupID, d.RolloutRing)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	scopeName := allDevices
	var scopeGroup *uuid.UUID
	if d.DeviceGroupID != nil && !inherited {
		scopeName, scopeGroup = d.GroupName, d.DeviceGroupID
	}

	out := protectionResponse{
		Device: protectionDevice{
			ID: d.ID, Hostname: d.Hostname, OS: d.OS, OSVersion: d.OSVersion,
			AgentVersion: d.AgentVersion, GroupID: d.DeviceGroupID, GroupName: d.GroupName,
			Retired: d.Retired, Quarantined: d.Quarantined,
		},
		Policy: protectionPolicy{
			Running: d.BundleVersion, Due: due, Latest: latest,
			Scope: scopeName, Inherited: inherited,
			Ring: d.RolloutRing, RingName: rollout.RingName(d.RolloutRing),
			WaitingOnRing: latest > due,
			Rolling:       s.rollingInfo(r, tenantID, scopeGroup),
		},
		Extension: protectionExtension{
			Reporting: d.ExtensionOK, Browsers: coverage.Browsers(d.Browsers),
			InventoryReported: d.SoftwareReportedAt != nil,
			Install:           d.BrowserInstall,
		},
		Content: protectionContent{
			Running: d.ContentVersion, Distributing: s.content.Version, Rejected: d.ContentRejected,
		},
		Health: protectionHealth{
			Reported: d.HealthReportedAt != nil, LastSeenAt: d.LastSeenAt, EnrolledAt: d.EnrolledAt,
			SpoolDepth: d.SpoolDepth, SpoolBytes: d.SpoolBytes, EventsDropped: d.EventsDropped,
			SpoolBlocked: d.SpoolBlocked,
			Crashes:      d.Crashes, VerdictTimeouts: d.VerdictTimeouts,
			EvalErrors: d.EvalErrors, SpoolWriteFailures: d.SpoolWriteFailures,
			WatchOverflows: d.WatchOverflows, VerdictFailOpen: d.VerdictFailOpen,
			BrowserMissed: d.BrowserMissed,
			UserMode:      d.UserMode, InsecureTransport: d.InsecureTransport,
			OCR: d.OCR, SecurityProducts: d.SecurityProducts,
		},
		Gaps:        coverage.Derive(d, time.Now(), coverage.OptionsFor(settings)),
		SilentHours: settings.SilentHours,
	}
	if out.Gaps == nil {
		out.Gaps = []coverage.Gap{}
	}
	if out.Extension.Browsers == nil {
		out.Extension.Browsers = []string{}
	}
	_, note := coverage.CanBlockOn(d.OS)
	out.Enforcement = protectionEnforcement{
		Mode: d.Mode, HookAttached: d.ShimHealthy, PlatformNote: note,
		EmergencyStop: kill.Disabled,
		CanBlock:      d.Mode == "enforce" && d.ShimHealthy && !kill.Disabled,
	}

	applies, err := s.appliesToDevice(r, tenantID, d, due)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out.Applies = applies
	writeJSON(w, r, http.StatusOK, out)
}

// appliesToDevice reads the bundle the device runs -- or, when it runs none we
// know of, the one it is due -- against the device.
func (s *Server) appliesToDevice(r *http.Request, tenantID uuid.UUID, d store.DeviceCoverage, due int64) (protectionApplies, error) {
	out := protectionApplies{Source: "none", Policies: []coverage.AppliedPolicy{}}
	var b store.Bundle
	found := false
	for _, try := range []struct {
		version int64
		source  string
	}{{d.BundleVersion, "running"}, {due, "due"}} {
		if try.version <= 0 {
			continue
		}
		got, err := s.db.BundleManifestByVersion(r.Context(), tenantID, try.version)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, err
		}
		b, out.Source, found = got, try.source, true
		break
	}
	if !found {
		return out, nil
	}

	out.BundleVersion = b.Version
	out.Scope = allDevices
	if b.DeviceGroupID != nil {
		out.Scope = d.GroupName
	} else if d.DeviceGroupID != nil {
		out.Inherited = true
	}
	m, ok := bundle.ManifestFor(b)
	out.ContentsRecorded = ok
	if !ok {
		return out, nil
	}
	out.Policies = coverage.Effective(m, coverage.Target{
		DeviceID: d.ID.String(), OS: d.OS, Scope: out.Scope, Inherited: out.Inherited, At: time.Now(),
	})
	return out, nil
}

type coverageDevice struct {
	DeviceID uuid.UUID      `json:"device_id"`
	Hostname string         `json:"hostname"`
	OS       string         `json:"os"`
	Gaps     []coverage.Gap `json:"gaps"`
}

type coverageResponse struct {
	SilentHours int `json:"silent_hours"`
	// Live is every device still in the fleet; WithGaps how many of them have
	// at least one gap. Devices lists only those, most gaps first.
	Live     int              `json:"live"`
	WithGaps int              `json:"with_gaps"`
	ByKind   map[string]int   `json:"by_kind"`
	Devices  []coverageDevice `json:"devices"`
}

// handleCoverageGaps lists the fleet's devices that have a coverage gap.
func (s *Server) handleCoverageGaps(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	settings, err := s.db.CoverageSettings(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	devices, err := s.db.DeviceCoverageStates(r.Context(), tenantID, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now, opt := time.Now(), coverage.OptionsFor(settings)
	out := coverageResponse{SilentHours: settings.SilentHours, Live: len(devices),
		ByKind: map[string]int{}, Devices: []coverageDevice{}}
	for _, d := range devices {
		gaps := coverage.Derive(d, now, opt)
		if len(gaps) == 0 {
			continue
		}
		for _, g := range gaps {
			out.ByKind[g.Kind]++
		}
		// An informational gap is counted by kind but does not make the
		// device one "with gaps".
		if len(coverage.Actionable(gaps)) == 0 {
			continue
		}
		out.Devices = append(out.Devices, coverageDevice{DeviceID: d.ID, Hostname: d.Hostname, OS: d.OS, Gaps: gaps})
	}
	out.WithGaps = len(out.Devices)
	writeJSON(w, r, http.StatusOK, out)
}

// coverageSettingsResponse is the tenant's settings plus the minimum agent
// version the platform sets and the one in effect, so the console can say
// "the platform requires 1.4.0; you require 1.5.0" without knowing the rule.
type coverageSettingsResponse struct {
	store.CoverageSettings
	PlatformMinAgentVersion  string `json:"platform_min_agent_version"`
	EffectiveMinAgentVersion string `json:"effective_min_agent_version"`
}

func coverageSettingsOut(s store.CoverageSettings) coverageSettingsResponse {
	platform := agentversion.PlatformMinimum()
	return coverageSettingsResponse{CoverageSettings: s, PlatformMinAgentVersion: platform,
		EffectiveMinAgentVersion: agentversion.EffectiveMinimum(platform, s.MinAgentVersion)}
}

func (s *Server) handleGetCoverageSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	settings, err := s.db.CoverageSettings(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, coverageSettingsOut(settings))
}

// handleSetCoverageSettings changes how long a device may be silent before it
// has a gap. Admin-only and audited: it decides which machines the console
// calls protected.
func (s *Server) handleSetCoverageSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req struct {
		SilentHours int `json:"silent_hours"`
		// InstanceStaleDays is optional; absent leaves it as it is.
		InstanceStaleDays *int `json:"instance_stale_days"`
		// MinAgentVersion is optional; absent leaves it, "" clears it.
		// Agents below it are told to update and shown as unsupported.
		MinAgentVersion *string `json:"min_agent_version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if req.SilentHours < 1 || req.SilentHours > store.MaxSilentHours {
		writeError(w, r, http.StatusBadRequest, "silent_hours must be between 1 and 720")
		return
	}
	if req.InstanceStaleDays != nil && (*req.InstanceStaleDays < 0 || *req.InstanceStaleDays > 365) {
		writeError(w, r, http.StatusBadRequest, "instance_stale_days must be between 0 (off) and 365")
		return
	}
	if req.MinAgentVersion != nil {
		v := strings.TrimSpace(*req.MinAgentVersion)
		if agentversion.ValidMinimum(v) != nil {
			writeError(w, r, http.StatusBadRequest, "min_agent_version must be a release version like 1.4.0, or empty for none")
			return
		}
		req.MinAgentVersion = &v
	}
	before, err := s.db.CoverageSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := p.UserID
	if err := s.db.SetCoverageSettings(r.Context(), p.TenantID, req.SilentHours, &by, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"silent_hours_from": before.SilentHours, "silent_hours_to": req.SilentHours}
	if req.InstanceStaleDays != nil {
		if err := s.db.SetInstanceStaleDays(r.Context(), p.TenantID, *req.InstanceStaleDays, &by, time.Now()); err != nil {
			s.fail(w, r, err)
			return
		}
		detail["instance_stale_days_from"] = before.InstanceStaleDays
		detail["instance_stale_days_to"] = *req.InstanceStaleDays
	}
	if req.MinAgentVersion != nil {
		if err := s.db.SetMinAgentVersion(r.Context(), p.TenantID, *req.MinAgentVersion, &by, time.Now()); err != nil {
			s.fail(w, r, err)
			return
		}
		detail["min_agent_version_from"] = before.MinAgentVersion
		detail["min_agent_version_to"] = *req.MinAgentVersion
	}
	s.auditOn(r, p, "coverage.configure", "tenant", p.TenantID.String(), detail)
	after, err := s.db.CoverageSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, coverageSettingsOut(after))
}

type memberScopePolicies struct {
	Scope         string                   `json:"scope"`
	DeviceGroupID *uuid.UUID               `json:"device_group_id,omitempty"`
	BundleVersion int64                    `json:"bundle_version"`
	Recorded      bool                     `json:"contents_recorded"`
	Policies      []coverage.AppliedPolicy `json:"policies"`
}

type memberPoliciesResponse struct {
	UserID uuid.UUID `json:"user_id"`
	Email  string    `json:"email"`
	// NamesPerson is the live policies whose user selector names this person:
	// they follow the person to whichever device they sign in on.
	NamesPerson []coverage.AppliedPolicy `json:"names_person"`
	// Scopes is, per scope with a live bundle, every policy that can apply to
	// this person on a device in that scope. Which scope applies depends on
	// the device they use, which this view does not track.
	Scopes []memberScopePolicies `json:"scopes"`
}

// handleMemberPolicies answers "what applies to this person": per scope, the
// live policies that are not limited to somebody else, and separately the
// ones that name them. Read from the published bundles' manifests and the
// person's sign-in name only -- no device or activity history is consulted.
func (s *Server) handleMemberPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	userID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed user id")
		return
	}
	ctx := r.Context()
	m, err := s.db.GetMember(ctx, tenantID, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such member")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	heads, err := s.db.LatestBundlePerScope(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	groups, err := s.db.ListDeviceGroups(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	groupName := map[uuid.UUID]string{}
	for _, g := range groups {
		groupName[g.ID] = g.Name
	}

	out := memberPoliciesResponse{UserID: m.ID, Email: m.Email,
		NamesPerson: []coverage.AppliedPolicy{}, Scopes: []memberScopePolicies{}}
	seen := map[string]bool{}
	now := time.Now()
	for _, b := range heads {
		scope := memberScopePolicies{Scope: allDevices, DeviceGroupID: b.DeviceGroupID,
			BundleVersion: b.Version, Policies: []coverage.AppliedPolicy{}}
		if b.DeviceGroupID != nil {
			scope.Scope = groupName[*b.DeviceGroupID]
		}
		manifest, ok := bundle.ManifestFor(b)
		scope.Recorded = ok
		if ok {
			for _, a := range coverage.Effective(manifest, coverage.Target{Person: m.Email, Scope: scope.Scope, At: now}) {
				if a.Applies == coverage.AppliesNo {
					continue
				}
				scope.Policies = append(scope.Policies, a)
				if coverage.NamesPerson(a) && !seen[a.ID] {
					seen[a.ID] = true
					out.NamesPerson = append(out.NamesPerson, a)
				}
			}
		}
		out.Scopes = append(out.Scopes, scope)
	}
	writeJSON(w, r, http.StatusOK, out)
}
