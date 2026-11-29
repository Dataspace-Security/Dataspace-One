package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/content"
	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The server side of four console pages built from the mockups:
//
//   - Data types: switching a built-in identifier off (it reaches devices in
//     the next published bundle), matches per identifier, and a sample
//     tester that runs the detector set the endpoints run;
//   - Destinations: events per destination group and per host pattern,
//     matched with the endpoint's own host matcher;
//   - Device control: every removable device seen per computer and serial;
//   - Data flow: events by team (device group), channel and outcome, and a
//     CSV of the same counts.
//
// Every read is tenant-scoped twice: the handler takes the tenant from the
// principal and the store reads inside InTenant (row-level security).

// statsRange reads ?range=7d|30d (default 7d) into a window ending now.
func statsRange(r *http.Request, now time.Time) (string, time.Time, error) {
	switch raw := r.URL.Query().Get("range"); raw {
	case "", "7d":
		return "7d", now.Add(-7 * 24 * time.Hour), nil
	case "30d":
		return "30d", now.Add(-30 * 24 * time.Hour), nil
	default:
		return "", time.Time{}, errors.New("range must be 7d or 30d")
	}
}

// dataFlowRange is statsRange plus the two wider windows the Data flow page
// has always offered: 90d and all (since the beginning, a zero since).
func dataFlowRange(r *http.Request, now time.Time) (string, time.Time, error) {
	switch r.URL.Query().Get("range") {
	case "90d":
		return "90d", now.Add(-90 * 24 * time.Hour), nil
	case "all":
		return "all", time.Time{}, nil
	}
	rng, since, err := statsRange(r, now)
	if err != nil {
		return "", time.Time{}, errors.New("range must be 7d, 30d, 90d or all")
	}
	return rng, since, nil
}

// --- Data types: built-in identifiers -----------------------------------------

// builtInDetector reports whether id is one of the deployment's detectors
// (the built-in set or the content pack's), not a tenant's own.
func (s *Server) builtInDetector(id string) bool {
	return !strings.HasPrefix(id, detection.CustomPrefix) && slices.Contains(s.content.Detectors, id)
}

// handleSetClassifierEnabled switches a built-in identifier on or off for the
// tenant. Off means the endpoints stop running it at the next publish, so it
// is admin-only and audited; switching off one that an enabled policy uses
// weakens that policy without touching it, so it asks for the same step-up a
// weakening edit does, and the response names those policies.
//
// PUT /api/v1/classifiers/{id}  {"enabled": false}
func (s *Server) handleSetClassifierEnabled(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !s.builtInDetector(id) {
		writeError(w, r, http.StatusNotFound,
			"no such built-in identifier; your own detectors are switched off by deleting them")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil || req.Enabled == nil {
		writeError(w, r, http.StatusBadRequest, `body must be {"enabled": true|false}`)
		return
	}
	using, err := s.enabledPoliciesNamingDetector(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !*req.Enabled && len(using) > 0 && !s.requireStepUp(w, r, p, "detector.disable") {
		return
	}
	changed, err := s.db.SetDetectorEnabled(r.Context(), p.TenantID, id, *req.Enabled, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if changed {
		action := "detector.enable"
		if !*req.Enabled {
			action = "detector.disable"
		}
		detail := map[string]any{"policies_using": len(using)}
		if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
			detail["step_up"] = stepUp
		}
		s.auditOn(r, p, action, "detector", id, detail)
	}
	if using == nil {
		using = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"id": id, "enabled": *req.Enabled, "changed": changed,
		// The enabled policies that name it, quoted, as the delete refusal
		// names them.
		"policies_using": using,
	})
}

// handleClassifierStats reports, for every detector, how many matches the
// endpoints reported in the window and on how many events. Readable by
// every role, like the classifier list.
//
// GET /api/v1/classifiers/stats?range=7d|30d
func (s *Server) handleClassifierStats(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rng, since, err := statsRange(r, time.Now())
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	counts, err := s.db.DetectorMatches(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	off, err := s.db.DisabledDetectorIDs(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if counts == nil {
		counts = []store.DetectorMatchCount{}
	}
	var total int64
	for _, c := range counts {
		total += c.Matches
	}
	if off == nil {
		off = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"range": rng, "since": since.UTC().Format(time.RFC3339),
		"detectors": counts, "total": total,
		// The tenant's switched-off built-ins, for the switches.
		"disabled": off,
		// What the console says about each built-in: description, how a
		// candidate is checked, region and a masked synthetic sample.
		"catalogue": detection.Catalogue(s.content.Detectors),
	})
}

// testerRegistry is the detector set an endpoint of this tenant runs: the
// deployment's content pack (or the built-in set), plus the tenant's own
// detectors that build, minus the built-ins the tenant switched off unless
// includeDisabled. The same construction internal/agent/decision makes from
// a bundle, so the tester answers for the fleet, not for an approximation.
func (s *Server) testerRegistry(r *http.Request, tenantID uuid.UUID, includeDisabled bool) (*detection.Registry, []string, error) {
	var ext detection.Extension
	if token := s.bundles.ContentToken(); token != "" {
		if key, _, err := license.VendorKey(); err == nil {
			if pack, err := content.Parse(key, token); err == nil {
				ext = pack.Extension
			}
		}
	}
	customs, err := s.db.ListCustomDetectors(r.Context(), tenantID)
	if err != nil {
		return nil, nil, err
	}
	var valid []detection.PatternSpec
	for _, c := range customs {
		spec := c.Spec()
		if _, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{spec}}); err == nil {
			valid = append(valid, spec)
		}
	}
	reg, err := detection.Extend(ext.With(valid))
	if err != nil {
		if reg, err = detection.Extend(ext); err != nil {
			reg = detection.Default()
		}
	}
	off, err := s.db.DisabledDetectorIDs(r.Context(), tenantID)
	if err != nil {
		return nil, nil, err
	}
	if !includeDisabled {
		reg = reg.Without(off...)
	}
	return reg, off, nil
}

// testFinding is one span in the tester's answer. Start and End count UTF-16
// code units, the way the console's strings do.
type testFinding struct {
	ID      string `json:"id"`
	Start   int    `json:"start"`
	End     int    `json:"end"`
	Counted bool   `json:"counted"`
	Reason  string `json:"reason"`
}

// handleTestClassifiers runs sample text through the tenant's detector set
// and says what would match and why, including candidates a checksum
// refused. Nothing is stored or logged: the text exists only for the length
// of the request. Admin-only, like trying a custom detector.
//
// POST /api/v1/classifiers/test  {"text": "...", "include_disabled": false}
func (s *Server) handleTestClassifiers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req struct {
		Text            string `json:"text"`
		IncludeDisabled bool   `json:"include_disabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTrySample+16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Text) > maxTrySample {
		writeError(w, r, http.StatusBadRequest, "sample text is limited to 64 KB")
		return
	}
	if !utf8.ValidString(req.Text) {
		writeError(w, r, http.StatusBadRequest, "sample text must be UTF-8")
		return
	}
	reg, off, err := s.testerRegistry(r, p.TenantID, req.IncludeDisabled)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Typed text, like a paste or a prompt: the endpoint scans those with the
	// test-data rule off (Options.IgnoreNegativeContext), and a sample with
	// "test" in it should not hide what it holds.
	opt := detection.DefaultOptions()
	opt.IgnoreNegativeContext = true
	found, res := reg.Test(req.Text, opt)
	toUnits := utf16Offsets(req.Text)
	out := make([]testFinding, 0, len(found))
	for _, f := range found {
		out = append(out, testFinding{ID: f.Detector, Start: toUnits(f.Start), End: toUnits(f.End),
			Counted: f.Counted, Reason: f.Reason})
	}
	if off == nil {
		off = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"findings": out, "counts": res.Counts, "label": res.Label.Name,
		"detectors_run": len(reg.IDs()), "include_disabled": req.IncludeDisabled,
		"disabled": off,
	})
}

// utf16Offsets maps byte offsets in s to UTF-16 code-unit offsets.
func utf16Offsets(s string) func(int) int {
	return func(b int) int {
		if b > len(s) {
			b = len(s)
		}
		n := 0
		for _, r := range s[:b] {
			n += len(utf16.Encode([]rune{r}))
		}
		return n
	}
}

// --- Destinations: events per group and host -----------------------------------

type destinationHostStat struct {
	Pattern string `json:"pattern"`
	// MatchedBy is how the endpoint matches the pattern: "domain" (this host
	// exactly) or "subdomains" (a *. pattern: the domain and every subdomain).
	MatchedBy string `json:"matched_by"`
	Note      string `json:"note"`
	Events    int64  `json:"events"`
}

type destinationGroupStat struct {
	Slug        string                `json:"slug"`
	AccountKind string                `json:"account_kind"`
	Events      int64                 `json:"events"`
	Hosts       []destinationHostStat `json:"hosts"`
}

// handleDestinationGroupStats counts labelled events per destination group
// and per host pattern in the window. A host is matched to a pattern with
// policy.DomainMatches, the endpoint's own matcher, so a count here is what
// a rule on the group would have seen. An event to a host two groups cover
// counts in each group, and once in the risky total.
//
// "Risky" is every group whose account kind is not corporate; corporate
// groups are counted apart.
//
// GET /api/v1/destination-groups/stats?range=7d|30d
func (s *Server) handleDestinationGroupStats(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rng, since, err := statsRange(r, time.Now())
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	groups, err := s.db.ListDestinationGroups(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	hosts, err := s.db.DestinationHostEvents(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]destinationGroupStat, 0, len(groups))
	risky, corporate := map[string]int64{}, map[string]int64{}
	for _, g := range groups {
		gs := destinationGroupStat{Slug: g.Slug, AccountKind: g.AccountKind,
			Hosts: make([]destinationHostStat, 0, len(g.Domains))}
		inGroup := map[string]int64{}
		for _, pattern := range g.Domains {
			hs := destinationHostStat{Pattern: pattern, MatchedBy: "domain", Note: "Matches this host only."}
			if strings.HasPrefix(pattern, "*.") {
				hs.MatchedBy = "subdomains"
				hs.Note = fmt.Sprintf("Matches %s and every subdomain of it.", strings.TrimPrefix(pattern, "*."))
			}
			for _, h := range hosts {
				if policy.DomainMatches(pattern, h.Host) {
					hs.Events += h.Events
					inGroup[h.Host] = h.Events
				}
			}
			gs.Hosts = append(gs.Hosts, hs)
		}
		for host, n := range inGroup {
			gs.Events += n
			if g.AccountKind == "corporate" {
				corporate[host] = n
			} else {
				risky[host] = n
			}
		}
		out = append(out, gs)
	}
	sum := func(m map[string]int64) (t int64) {
		for _, n := range m {
			t += n
		}
		return t
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"range": rng, "since": since.UTC().Format(time.RFC3339),
		"groups": out, "risky_events": sum(risky), "corporate_events": sum(corporate),
	})
}

// --- Device control: removable media seen ------------------------------------

type removableSeenRow struct {
	VID      string `json:"vid,omitempty"`
	PID      string `json:"pid,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Class    string `json:"class"`
	DeviceID string `json:"device_id"`
	Hostname string `json:"hostname"`
	UserRef  string `json:"user_ref,omitempty"`
	// UserPseudonym is true when UserRef is the tenant's pseudonym for the
	// person, not the recorded name.
	UserPseudonym bool   `json:"user_pseudonym,omitempty"`
	LastSeen      string `json:"last_seen"`
	Events        int64  `json:"events"`
	Events7d      int64  `json:"events_7d"`
	Blocked7d     int64  `json:"blocked_7d"`
	WouldBlock7d  int64  `json:"would_block_7d"`
	Copies7d      int64  `json:"copies_7d"`
	TopLabel      string `json:"top_label,omitempty"`
	// AllowedRuleID is the enabled, unexpired allow rule (by serial or by
	// vendor and product) whose match and scope cover this device on this
	// computer, if any.
	AllowedRuleID string `json:"allowed_rule_id,omitempty"`
	// AllowedEnforcing is true when that rule is in Enforce: an allow takes
	// a device away from the rules below it only while it enforces
	// (policy.ApplyDeviceControlOrder), so one in Simulate or Notify lists
	// the device without exempting it yet.
	AllowedEnforcing bool `json:"allowed_enforcing,omitempty"`
	// RestrictedRuleID is the restricting rule (block, read-only, encrypted
	// only) that decides for this device on this computer, if any: the first
	// one in evaluation order that covers it before an enforcing rule takes
	// it away (policy.ApplyDeviceControlOrder). Empty means no device rule
	// restricts it, so it can be used and is recorded.
	RestrictedRuleID string `json:"restricted_rule_id,omitempty"`
	// RestrictedAction is that rule's action.
	RestrictedAction string `json:"restricted_action,omitempty"`
	// RestrictedEnforcing is true when that rule is in Enforce. When false
	// the rule is in Simulate or Notify: the device is still usable and its
	// use is recorded as what the rule would do.
	RestrictedEnforcing bool `json:"restricted_enforcing,omitempty"`
}

// handleDeviceControlSeen lists every removable device seen on each computer
// in the window, newest first, with the last 7 days' outcomes. Readable by
// every role, like the vendor rollup it refines (handleRemovableEstate).
//
// There are no model names: mapping a vendor and product id to a name needs
// a sourced USB id table (store.RemovableEstate says why), so the console
// shows the ids. Class is "mass_storage" for every row, because removable
// storage mounted as a volume is the only kind the agents see.
//
// GET /api/v1/device-control/seen?days=30
func (s *Server) handleDeviceControlSeen(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	days := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 90 {
			writeError(w, r, http.StatusBadRequest, "days must be 1 to 90")
			return
		}
		days = n
	}
	now := time.Now()
	since := now.Add(-time.Duration(days) * 24 * time.Hour)
	recent := now.Add(-7 * 24 * time.Hour)
	seen, err := s.db.RemovableSeenSince(r.Context(), tenantID, since, recent)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rules, err := s.db.ListDeviceControlRules(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	out := make([]removableSeenRow, 0, len(seen))
	for _, sn := range seen {
		row := removableSeenRow{
			VID: sn.VID, PID: sn.PID, Serial: sn.Serial, Class: string(policy.DeviceClassMassStorage),
			DeviceID: sn.DeviceID.String(), Hostname: sn.Hostname,
			LastSeen: sn.LastSeen.UTC().Format(time.RFC3339Nano), Events: sn.Events,
			Events7d: sn.Events7d, Blocked7d: sn.Blocked7d, WouldBlock7d: sn.WouldBlock7d,
			Copies7d: sn.Copies7d, TopLabel: sn.TopLabel,
		}
		if rule := allowRuleFor(rules, sn, now); rule != nil {
			row.AllowedRuleID = rule.PolicyID.String()
			row.AllowedEnforcing = rule.Stage == "enforce"
		}
		if rule := restrictingRuleFor(rules, sn, now); rule != nil {
			row.RestrictedRuleID = rule.PolicyID.String()
			row.RestrictedAction = string(rule.Rule.Action)
			row.RestrictedEnforcing = rule.Stage == "enforce"
		}
		row.UserRef, row.UserPseudonym = view.User(sn.UserRef, false)
		out = append(out, row)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"days": days, "since": since.UTC().Format(time.RFC3339), "devices": out,
	})
}

// allowRuleFor is the first enabled, unexpired allow-list rule (serial or
// vendor/product) that covers a device seen on a computer: its match fits
// the device and its scope fits the computer, the group or the person last
// signed in. nil when none does.
func allowRuleFor(rules []store.DeviceControlRule, sn store.RemovableSeen, now time.Time) *store.DeviceControlRule {
	for i := range rules {
		r := rules[i]
		if !r.Enabled || r.Rule.Action != policy.DeviceAllow || !deviceRuleLive(r.Rule, now) {
			continue
		}
		if k := r.Rule.Match.Kind; k != policy.DeviceMatchSerial && k != policy.DeviceMatchVIDPID {
			continue
		}
		if deviceRuleCovers(r.Rule, sn) {
			return &rules[i]
		}
	}
	return nil
}

// restrictingRuleFor is the restricting rule that decides for a seen device,
// walking the rules in evaluation order the way the compiled bundle does
// (policy.ApplyDeviceControlOrder): the first enforcing rule that covers the
// device decides and nothing after it applies; a rule in Simulate or Notify
// decides nothing, so the walk goes on past it. It answers the enforcing
// restricting rule when one decides, else the first non-enforcing one met
// before an enforcing rule (what the device would be held to), else nil.
func restrictingRuleFor(rules []store.DeviceControlRule, sn store.RemovableSeen, now time.Time) *store.DeviceControlRule {
	var pending *store.DeviceControlRule
	for i := range rules {
		r := rules[i]
		if !r.Enabled || !deviceRuleLive(r.Rule, now) || !deviceRuleCovers(r.Rule, sn) {
			continue
		}
		enforcing := r.Stage == "enforce"
		if r.Rule.Action == policy.DeviceAllow {
			if enforcing {
				break
			}
			continue
		}
		if enforcing {
			return &rules[i]
		}
		if pending == nil {
			pending = &rules[i]
		}
	}
	return pending
}

// deviceRuleLive is false once an allow rule's end date has passed.
func deviceRuleLive(rule policy.DeviceRule, now time.Time) bool {
	return rule.ExpiresAt == nil || rule.ExpiresAt.After(now)
}

// deviceRuleCovers reports whether a rule's match fits a seen removable
// storage device and its scope fits the computer, its group or the person
// last signed in on it.
func deviceRuleCovers(rule policy.DeviceRule, sn store.RemovableSeen) bool {
	switch rule.Match.Kind {
	case policy.DeviceMatchAnyRemovable:
	case policy.DeviceMatchClass:
		if rule.Match.Class != policy.DeviceClassMassStorage {
			return false
		}
	case policy.DeviceMatchSerial:
		if sn.Serial == "" || !strings.EqualFold(rule.Match.Serial, sn.Serial) {
			return false
		}
	case policy.DeviceMatchVIDPID:
		if sn.VID == "" || !strings.EqualFold(rule.Match.VID, sn.VID) ||
			(rule.Match.PID != "" && !strings.EqualFold(rule.Match.PID, sn.PID)) {
			return false
		}
	default:
		return false
	}
	switch {
	case rule.DeviceGroup != "":
		return sn.DeviceGroupID != nil && strings.EqualFold(rule.DeviceGroup, sn.DeviceGroupID.String())
	case rule.Device != "":
		return strings.EqualFold(rule.Device, sn.DeviceID.String())
	case rule.User != "":
		return strings.EqualFold(rule.User, sn.UserRef)
	}
	return true
}

// --- Data flow by team and outcome -------------------------------------------

type groupFlowRow struct {
	// GroupID is "" for devices in no group, shown as "Other".
	GroupID        string `json:"group_id"`
	GroupName      string `json:"group_name"`
	Channel        string `json:"channel"`
	Allowed        int64  `json:"allowed"`
	Warned         int64  `json:"warned"`
	WouldBlock     int64  `json:"would_block"`
	Blocked        int64  `json:"blocked"`
	TopDestination string `json:"top_destination,omitempty"`
	TopLabel       string `json:"top_label,omitempty"`
}

// dataFlowByGroup reads the team × channel × outcome rollup for a request.
func (s *Server) dataFlowByGroup(w http.ResponseWriter, r *http.Request) (string, time.Time, []groupFlowRow, bool) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return "", time.Time{}, nil, false
	}
	rng, since, err := dataFlowRange(r, time.Now())
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return "", time.Time{}, nil, false
	}
	flows, err := s.db.DataFlowByGroup(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return "", time.Time{}, nil, false
	}
	view := s.peopleView(r)
	out := make([]groupFlowRow, 0, len(flows))
	for _, f := range flows {
		row := groupFlowRow{GroupName: f.GroupName, Channel: f.Channel, Allowed: f.Allowed,
			Warned: f.Warned, WouldBlock: f.WouldBlock, Blocked: f.Blocked,
			// A path can name a person's home folder; pseudonyms hide it.
			TopDestination: view.Path(f.TopDestination, false), TopLabel: f.TopLabel}
		if f.GroupID != nil {
			row.GroupID = f.GroupID.String()
		} else {
			row.GroupName = "Other"
		}
		out = append(out, row)
	}
	return rng, since, out, true
}

// handleDataFlowByGroup is GET /api/v1/analytics/data-flow?by=group&range=7d|30d|90d|all:
// the totals, the outcome split and one row per team and channel. Teams are
// device groups; a person is never a row. Readable by every role, like the
// event list it aggregates.
func (s *Server) handleDataFlowByGroup(w http.ResponseWriter, r *http.Request) {
	rng, since, flows, ok := s.dataFlowByGroup(w, r)
	if !ok {
		return
	}
	var allowed, warned, would, blocked int64
	for _, f := range flows {
		allowed += f.Allowed
		warned += f.Warned
		would += f.WouldBlock
		blocked += f.Blocked
	}
	sinceText := ""
	if !since.IsZero() {
		sinceText = since.UTC().Format(time.RFC3339)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"range": rng, "since": sinceText,
		"total": allowed + warned + would + blocked,
		"outcomes": map[string]int64{
			"allowed": allowed, "warned": warned, "would_block": would, "blocked": blocked,
		},
		"flows": flows,
	})
}

// csvCell keeps a spreadsheet from reading a cell as a formula: a group name
// is tenant text, and "=HYPERLINK(...)" in one would run when opened.
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// handleDataFlowCSV is GET /api/v1/analytics/data-flow.csv?range=7d|30d|90d|all: one
// row per team × channel × outcome, counts only, never event contents. The
// export is audited (analytics.export).
func (s *Server) handleDataFlowCSV(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rng, since, flows, ok := s.dataFlowByGroup(w, r)
	if !ok {
		return
	}
	sort.SliceStable(flows, func(i, j int) bool {
		if flows[i].GroupName != flows[j].GroupName {
			return flows[i].GroupName < flows[j].GroupName
		}
		return flows[i].Channel < flows[j].Channel
	})
	s.auditOn(r, p, "analytics.export", "data_flow", rng, map[string]any{
		"format": "csv", "range": rng, "rows": len(flows) * 4,
	})
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="data-flow-%s-%s.csv"`,
		rng, time.Now().UTC().Format(time.DateOnly)))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"team", "channel", "outcome", "events", "since"})
	for _, f := range flows {
		for _, o := range []struct {
			name string
			n    int64
		}{{"allowed", f.Allowed}, {"warned", f.Warned}, {"would_block", f.WouldBlock}, {"blocked", f.Blocked}} {
			sinceText := "all"
			if !since.IsZero() {
				sinceText = since.UTC().Format(time.RFC3339)
			}
			_ = cw.Write([]string{csvCell(f.GroupName), csvCell(f.Channel), o.name,
				strconv.FormatInt(o.n, 10), sinceText})
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		s.log.Error("data flow export failed mid-write", "err", err)
	}
}

// gapsP6Routes registers the endpoints above.
func (s *Server) gapsP6Routes() {
	s.mux.Handle("PUT /api/v1/classifiers/{id}", s.authenticated(s.handleSetClassifierEnabled))
	s.mux.Handle("GET /api/v1/classifiers/stats", s.authenticated(s.handleClassifierStats))
	s.mux.Handle("POST /api/v1/classifiers/test", s.authenticated(s.handleTestClassifiers))
	s.mux.Handle("GET /api/v1/destination-groups/stats", s.authenticated(s.handleDestinationGroupStats))
	s.mux.Handle("GET /api/v1/device-control/seen", s.authenticated(s.handleDeviceControlSeen))
	s.mux.Handle("GET /api/v1/analytics/data-flow.csv", s.authenticated(s.handleDataFlowCSV))
}
