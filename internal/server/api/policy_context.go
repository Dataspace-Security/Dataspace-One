package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Policy context conditions (PRD 3.2), scheduled activation and conflict
// detection (PRD 3.1): validation, the workspace settings the conditions
// compare against, and the analysis the editor shows.

// --- Validation -------------------------------------------------------------

// contextFieldNames lists the context leaves set on one node, for
// conditionSingleFieldPerNode.
func contextFieldNames(c policy.Condition) []string {
	var out []string
	if c.Time != nil {
		out = append(out, "time")
	}
	if c.Network != nil {
		out = append(out, "network")
	}
	if c.Location != nil {
		out = append(out, "location")
	}
	if c.Risk != nil {
		out = append(out, "risk")
	}
	if c.Compliance != nil {
		out = append(out, "compliance")
	}
	if c.Owner != nil {
		out = append(out, "owner")
	}
	return out
}

// conditionContextEmpty reports whether no context leaf is set.
func conditionContextEmpty(c policy.Condition) bool { return len(contextFieldNames(c)) == 0 }

// Bounds on what a context leaf may list.
const (
	maxContextList   = 64
	maxTimeWindows   = 16
	maxContextString = 256
)

// contextLeafValid refuses a context leaf the endpoint could not evaluate:
// empty, out of its vocabulary, or malformed. Each message says what to write
// instead, the way the neighbouring checks do.
func contextLeafValid(c policy.Condition) error {
	if t := c.Time; t != nil {
		if t.BusinessHours == nil && len(t.Windows) == 0 {
			return errors.New("match: time names neither business_hours nor a window, so it matches nothing")
		}
		if len(t.Windows) > maxTimeWindows {
			return fmt.Errorf("match: time: at most %d windows", maxTimeWindows)
		}
		for _, w := range t.Windows {
			if err := validWindow(w.Days, w.Start, w.End); err != nil {
				return fmt.Errorf("match: time.windows: %w", err)
			}
		}
	}
	if n := c.Network; n != nil && n.Corporate == nil {
		return errors.New("match: network names nothing; set network.corporate to true (on the corporate " +
			"network) or false (off it)")
	}
	if l := c.Location; l != nil {
		if len(l.Sites) == 0 && len(l.Countries) == 0 {
			return errors.New("match: location names no site or country, so it matches nothing")
		}
		if err := boundedList("location.sites", l.Sites); err != nil {
			return err
		}
		for _, cc := range l.Countries {
			if !validCountry(cc) {
				return fmt.Errorf("match: location.countries: %q is not a two-letter ISO 3166 country code", cc)
			}
		}
	}
	if r := c.Risk; r != nil && policy.RiskBandRank(r.MinBand) == 0 {
		return fmt.Errorf("match: risk.min_band must be one of %s", strings.Join(policy.RiskBands, ", "))
	}
	if k := c.Compliance; k != nil {
		if k.Compliant == nil || len(k.Checks) == 0 {
			return errors.New("match: compliance needs checks and compliant (true for a device that passes " +
				"them all, false for one that fails any)")
		}
		for _, check := range k.Checks {
			if !slices.Contains(policy.ComplianceChecks, check) {
				return fmt.Errorf("match: compliance.checks: %q is not a check the server knows; the checks are %s",
					check, strings.Join(policy.ComplianceChecks, ", "))
			}
		}
	}
	if o := c.Owner; o != nil {
		if len(o.Users) == 0 && len(o.Groups) == 0 {
			return errors.New("match: owner names no user or group, so it matches nothing")
		}
		if err := boundedList("owner.users", o.Users); err != nil {
			return err
		}
	}
	return nil
}

func boundedList(field string, list []string) error {
	if len(list) > maxContextList {
		return fmt.Errorf("match: %s: at most %d entries", field, maxContextList)
	}
	for _, v := range list {
		if strings.TrimSpace(v) == "" || len(v) > maxContextString {
			return fmt.Errorf("match: %s: an entry is blank or too long", field)
		}
	}
	return nil
}

func validCountry(cc string) bool {
	if len(cc) != 2 {
		return false
	}
	for _, r := range cc {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return true
}

func validWindow(days []string, start, end string) error {
	for _, d := range days {
		if !slices.Contains(policy.WeekDays, strings.ToLower(d)) {
			return fmt.Errorf("%q is not a day; use %s", d, strings.Join(policy.WeekDays, ", "))
		}
	}
	if _, ok := policy.ParseClock(start); !ok {
		return fmt.Errorf("start %q is not a 24-hour HH:MM time", start)
	}
	if _, ok := policy.ParseClock(end); !ok {
		return fmt.Errorf("end %q is not a 24-hour HH:MM time", end)
	}
	return nil
}

// validateContextAndSchedule checks the schedule: an end must come after a
// start, and a schedule that has already ended would ship a rule that never
// applies.
func validateContextAndSchedule(doc policy.PolicyDocument) error {
	from, until := doc.ActiveFrom, doc.ActiveUntil
	if (from != nil && from.IsZero()) || (until != nil && until.IsZero()) {
		return errors.New("active_from and active_until must be RFC 3339 times, or left out")
	}
	if from != nil && until != nil && !until.After(*from) {
		return errors.New("active_until must be after active_from")
	}
	if until != nil && !until.After(time.Now()) {
		return errors.New("active_until is in the past, so the policy would never apply; " +
			"turn it off instead, or give a later end")
	}
	return nil
}

// contextReferencesResolve refuses a context condition that names something
// this workspace has not configured: business hours, the corporate network,
// a directory group as an owner department.
func (s *Server) contextReferencesResolve(ctx context.Context, tenantID uuid.UUID, match policy.Condition) error {
	var needHours, needNetwork bool
	var groups []string
	var walk func(c policy.Condition)
	walk = func(c policy.Condition) {
		if c.Time != nil && c.Time.BusinessHours != nil {
			needHours = true
		}
		if c.Network != nil {
			needNetwork = true
		}
		if c.Owner != nil {
			groups = append(groups, c.Owner.Groups...)
		}
		for _, sub := range c.All {
			walk(sub)
		}
		for _, sub := range c.Any {
			walk(sub)
		}
		if c.Not != nil {
			walk(*c.Not)
		}
	}
	walk(match)
	if needHours || needNetwork {
		pc, err := s.db.PolicyContextSettings(ctx, tenantID)
		if err != nil {
			return err
		}
		if needHours && pc.BusinessHours() == nil {
			return unresolvedReference{"time.business_hours: this workspace has no business hours set, so the " +
				"rule could never fire; set them under Settings, Policy context"}
		}
		if needNetwork && pc.CorporateNetwork() == nil {
			return unresolvedReference{"network: this workspace has no corporate network set (subnets, DNS " +
				"suffixes or VPN interfaces), so no device could tell; set it under Settings, Policy context"}
		}
	}
	if len(groups) > 0 {
		have, err := s.db.DirectoryGroupsExist(ctx, tenantID, groups)
		if err != nil {
			return fmt.Errorf("list directory groups: %w", err)
		}
		for _, id := range groups {
			if !have[id] {
				return unresolvedReference{fmt.Sprintf("owner.groups: %q is not a directory group in this "+
					"workspace, so the rule could never fire", id)}
			}
		}
	}
	return nil
}

// --- Conflict and shadow analysis -----------------------------------------

// policyScheduleView is one policy's schedule as the console shows it.
type policyScheduleView struct {
	ActiveFrom  *time.Time `json:"active_from,omitempty"`
	ActiveUntil *time.Time `json:"active_until,omitempty"`
	State       string     `json:"state"`
}

// policyAnalysis runs policy.Analyze over the workspace's enabled policies,
// compiled the way a publish compiles them (stage applied), with candidate in
// place of its stored version when given. It also returns every scheduled
// policy's state.
func (s *Server) policyAnalysis(ctx context.Context, tenantID uuid.UUID, candidate *policy.Policy) (
	[]policy.Finding, map[string]policyScheduleView, error) {

	stored, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	schedules := map[string]policyScheduleView{}
	set := make([]policy.Policy, 0, len(stored)+1)
	for _, p := range stored {
		if candidate != nil && p.ID.String() == candidate.ID {
			continue
		}
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			continue
		}
		compiled := policy.ApplyStage(policy.Policy{
			ID: p.ID.String(), Version: p.Version, Name: p.Name, Enabled: true, Severity: p.Severity,
			Order: p.Order, Match: doc.Match, Action: doc.Action, Exceptions: doc.Exceptions,
			ActiveFrom: doc.ActiveFrom, ActiveUntil: doc.ActiveUntil,
		}, policy.Stage(p.Stage))
		set = append(set, compiled)
		if st := policy.ScheduleState(doc.ActiveFrom, doc.ActiveUntil, now); st != "" {
			schedules[compiled.ID] = policyScheduleView{doc.ActiveFrom, doc.ActiveUntil, st}
		}
	}
	if candidate != nil {
		set = append(set, *candidate)
	}
	findings := policy.Analyze(set)
	if findings == nil {
		findings = []policy.Finding{}
	}
	return findings, schedules, nil
}

// warningsFor is the analysis findings that involve one policy, for the
// response to saving it. The policy is analysed as if enabled, so an author
// sees what it would collide with before switching it on. A failure to
// analyse is not a failure to save: the warnings are advice.
func (s *Server) warningsFor(ctx context.Context, tenantID, policyID uuid.UUID, req policyRequest, stage string) []policy.Finding {
	candidate := policy.ApplyStage(policy.Policy{
		ID: policyID.String(), Name: strings.TrimSpace(req.Name), Enabled: true, Severity: req.Severity,
		Order: req.EvalOrder, Match: req.Document.Match, Action: req.Document.Action,
		Exceptions: req.Document.Exceptions, ActiveFrom: req.Document.ActiveFrom, ActiveUntil: req.Document.ActiveUntil,
	}, policy.Stage(stage))
	findings, _, err := s.policyAnalysis(ctx, tenantID, &candidate)
	if err != nil {
		s.log.Warn("policy analysis failed", "tenant", tenantID, "err", err)
		return []policy.Finding{}
	}
	out := []policy.Finding{}
	for _, f := range findings {
		if f.PolicyID == candidate.ID || f.OtherID == candidate.ID {
			out = append(out, f)
		}
	}
	return out
}

// handlePolicyAnalysis is GET /api/v1/policies/analysis: shadowed and
// contradictory policies among those switched on, and every schedule's
// state. Warnings, never refusals.
func (s *Server) handlePolicyAnalysis(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	findings, schedules, err := s.policyAnalysis(r.Context(), p.TenantID, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"findings": findings, "schedules": schedules})
}

// --- Settings ----------------------------------------------------------------

func (s *Server) handleGetPolicyContext(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	settings, err := s.db.PolicyContextSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, settings)
}

// Bounds on the settings.
const (
	maxSubnets     = 256
	maxSites       = 256
	maxSuffixes    = 32
	maxVPNPrefixes = 16
)

// validatePolicyContext checks and normalises the settings.
func validatePolicyContext(in *store.PolicyContextSettings) error {
	hoursSet := len(in.BusinessDays) > 0 || in.BusinessStart != "" || in.BusinessEnd != ""
	if hoursSet {
		if len(in.BusinessDays) == 0 || in.BusinessStart == "" || in.BusinessEnd == "" {
			return errors.New("business hours need days, a start and an end")
		}
		for i, d := range in.BusinessDays {
			in.BusinessDays[i] = strings.ToLower(strings.TrimSpace(d))
		}
		if err := validWindow(in.BusinessDays, in.BusinessStart, in.BusinessEnd); err != nil {
			return fmt.Errorf("business hours: %w", err)
		}
	}
	if tz := strings.TrimSpace(in.BusinessTimezone); tz != "" {
		if _, err := time.LoadLocation(tz); err != nil {
			return fmt.Errorf("business_timezone: %q is not a time zone name such as Asia/Kolkata", tz)
		}
		in.BusinessTimezone = tz
	}
	if len(in.CorporateSubnets) > maxSubnets {
		return fmt.Errorf("at most %d corporate subnets", maxSubnets)
	}
	for i, sn := range in.CorporateSubnets {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(sn.CIDR))
		if err != nil {
			return fmt.Errorf("corporate_subnets: %q is not a CIDR range such as 10.20.0.0/16", sn.CIDR)
		}
		if prefix.Bits() == 0 {
			// 0.0.0.0/0 would put every device everywhere on the corporate
			// network: the off-network rules would never fire.
			return fmt.Errorf("corporate_subnets: %q covers every address", sn.CIDR)
		}
		in.CorporateSubnets[i].CIDR = prefix.Masked().String()
		if sn.Country != "" && !validCountry(sn.Country) {
			return fmt.Errorf("corporate_subnets: %q is not a two-letter country code", sn.Country)
		}
		in.CorporateSubnets[i].Country = strings.ToUpper(sn.Country)
		if len(sn.Site) > maxContextString {
			return errors.New("corporate_subnets: a site name is too long")
		}
	}
	if len(in.DNSSuffixes) > maxSuffixes || len(in.VPNInterfaces) > maxVPNPrefixes {
		return errors.New("too many DNS suffixes or VPN interface names")
	}
	for i, d := range in.DNSSuffixes {
		d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" || !strings.Contains(d, ".") || len(d) > 253 {
			return fmt.Errorf("dns_suffixes: %q is not a domain such as corp.example", in.DNSSuffixes[i])
		}
		in.DNSSuffixes[i] = d
	}
	for i, v := range in.VPNInterfaces {
		v = strings.TrimSpace(v)
		if len(v) < 2 || len(v) > 64 {
			return fmt.Errorf("vpn_interfaces: %q is too short or too long to name an interface", in.VPNInterfaces[i])
		}
		in.VPNInterfaces[i] = v
	}
	if len(in.Sites) > maxSites {
		return fmt.Errorf("at most %d sites", maxSites)
	}
	for i, sc := range in.Sites {
		if strings.TrimSpace(sc.Name) == "" || !validCountry(sc.Country) {
			return fmt.Errorf("sites: each site needs a name and a two-letter country code (%q)", sc.Name)
		}
		in.Sites[i].Country = strings.ToUpper(sc.Country)
	}
	if in.PatchMaxAgeDays == 0 {
		in.PatchMaxAgeDays = store.DefaultPatchMaxAgeDays
	}
	if in.PatchMaxAgeDays < 1 || in.PatchMaxAgeDays > 365 {
		return errors.New("patch_max_age_days must be between 1 and 365")
	}
	return nil
}

// handlePutPolicyContext replaces the settings. Admin, audited. The new values
// reach devices on the next publish (business hours, corporate network) and
// the next ops poll (site and country).
func (s *Server) handlePutPolicyContext(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var in store.PolicyContextSettings
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := validatePolicyContext(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.db.SetPolicyContextSettings(r.Context(), p.TenantID, in, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "policy_context.update", "tenant", p.TenantID.String(), map[string]any{
		"business_days": in.BusinessDays, "business_start": in.BusinessStart, "business_end": in.BusinessEnd,
		"subnets": len(in.CorporateSubnets), "dns_suffixes": in.DNSSuffixes, "vpn_interfaces": in.VPNInterfaces,
		"sites": len(in.Sites), "patch_max_age_days": in.PatchMaxAgeDays,
	})
	out, err := s.db.PolicyContextSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// policyContextRoutes registers the policy context, analysis and
// classification lifecycle routes (classification.go).
func (s *Server) policyContextRoutes() {
	s.mux.Handle("GET /api/v1/policies/analysis", s.authenticated(s.handlePolicyAnalysis))
	s.mux.Handle("GET /api/v1/settings/policy-context", s.authenticated(s.handleGetPolicyContext))
	s.mux.Handle("PUT /api/v1/settings/policy-context", s.authenticated(s.handlePutPolicyContext))
	s.classificationRoutes()
}
