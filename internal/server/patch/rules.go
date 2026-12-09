package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Auto-approve rules.
//
// "Auto-approve Critical security updates for the pilot ring after 24 h" is a
// rule: a standing approval a person wrote down once. Every pass of the
// automation loop, each enabled rule looks at the patches that are needed on
// some device, waiting for approval (or approved and never deployed), not
// deferred, and have been in the catalogue for at least DelayHours; for each
// that matches its classifications, severities and (when KEVOnly) fixes a
// known-exploited CVE, it:
//
//  1. records an approval of the package as "rule:<name>". The rule counts as
//     ONE approver: a severity whose policy needs two approvals still needs a
//     person for the second, so a rule cannot lower the two-person rule;
//  2. once the package is approved, creates a deployment through the fleet
//     rings at the rule's speed, approved by the rule, which promotes on its
//     own up to MaxRing (the pilot ring, in the example) and then waits for a
//     person to widen it. If the deployment two-person rule needs more than
//     one approver, it waits for a person instead of starting.
//
// Every step is audited under the rule's name, and the rule records when it
// last ran and what it did.

// AutoApproveRule is one rule.
type AutoApproveRule struct {
	ID              uuid.UUID  `json:"id"`
	Name            string     `json:"name"`
	Enabled         bool       `json:"enabled"`
	Classifications []string   `json:"classifications"`
	Severities      []string   `json:"severities"`
	KEVOnly         bool       `json:"kev_only"`
	DelayHours      int        `json:"delay_hours"`
	MaxRing         int        `json:"max_ring"`
	MaxRingName     string     `json:"max_ring_name"`
	Speed           string     `json:"speed"`
	CreatedBy       string     `json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedBy       string     `json:"updated_by,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastResult      string     `json:"last_result,omitempty"`
	RuleFilters
}

// RuleFilters narrow and time a rule (PRD 44, rulefilters.go).
type RuleFilters struct {
	// Vendors and Products: empty means any. A vendor matches the package's
	// vendor exactly (any case); a product matches when it appears in the
	// package title (any case).
	Vendors  []string `json:"vendors"`
	Products []string `json:"products"`
	// VersionMin and VersionMax bound the package version (inclusive);
	// empty is unbounded.
	VersionMin string `json:"version_min"`
	VersionMax string `json:"version_max"`
	// Trigger is "arrival" (DelayHours after the patch reached the
	// catalogue) or "patch_tuesday" (the first second-Tuesday-of-the-month,
	// plus PatchTuesdayOffsetDays, after the patch arrived, at midnight in
	// PatchTuesdayTZ).
	Trigger                string `json:"trigger"`
	PatchTuesdayOffsetDays int    `json:"patch_tuesday_offset_days"`
	PatchTuesdayTZ         string `json:"patch_tuesday_tz"`
	// KEVFastTrack: a patch that fixes a known-exploited CVE skips the
	// delay and the trigger, goes at emergency speed and may reach
	// KEVMaxRing on its own.
	KEVFastTrack bool `json:"kev_fast_track"`
	KEVMaxRing   int  `json:"kev_max_ring"`
}

// RuleInput is what an operator writes.
type RuleInput struct {
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	Classifications []string `json:"classifications"`
	Severities      []string `json:"severities"`
	KEVOnly         bool     `json:"kev_only"`
	DelayHours      int      `json:"delay_hours"`
	MaxRing         int      `json:"max_ring"`
	Speed           string   `json:"speed"`
	RuleFilters
}

var ruleSeverities = map[string]bool{"critical": true, "important": true, "moderate": true, "low": true}

func (in *RuleInput) validate() error {
	var errs []string
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 120 {
		errs = append(errs, "a name (1-120 characters) is required")
	}
	cs := []string{}
	for _, c := range in.Classifications {
		c = strings.TrimSpace(c)
		if c == "" || !ValidClassification(c) {
			errs = append(errs, fmt.Sprintf("unknown classification %q", c))
			continue
		}
		if !contains(cs, c) {
			cs = append(cs, c)
		}
	}
	in.Classifications = cs
	ss := []string{}
	for _, s := range in.Severities {
		s = strings.ToLower(strings.TrimSpace(s))
		if !ruleSeverities[s] {
			errs = append(errs, fmt.Sprintf("unknown severity %q", s))
			continue
		}
		if !contains(ss, s) {
			ss = append(ss, s)
		}
	}
	in.Severities = ss
	if in.DelayHours < 0 || in.DelayHours > 8760 {
		errs = append(errs, "delay_hours must be 0-8760")
	}
	if in.MaxRing < 0 || in.MaxRing >= len(fleetRingNames) {
		errs = append(errs, "max_ring must be 0 (pilot) to 4 (general)")
	}
	if in.Speed == "" {
		in.Speed = rollout.SpeedStandard
	}
	if !rollout.ValidSpeed(in.Speed) {
		errs = append(errs, "speed must be standard, cautious or emergency")
	}
	errs = append(errs, in.RuleFilters.validate()...)
	if len(in.Classifications) == 0 && len(in.Severities) == 0 && !in.KEVOnly &&
		len(in.Vendors) == 0 && len(in.Products) == 0 {
		// "Approve everything" is not a rule anyone should write by accident.
		errs = append(errs, "a rule must narrow by classification, severity, known-exploited, vendor or product")
	}
	if len(errs) > 0 {
		return errf(ErrInvalid, "%s", strings.Join(errs, "; "))
	}
	return nil
}

// matches reports whether update r falls under the rule (ignoring timing).
func (r AutoApproveRule) matches(u UpdateRow) bool {
	if len(r.Classifications) > 0 && !contains(r.Classifications, u.Classification) {
		return false
	}
	if len(r.Severities) > 0 && !contains(r.Severities, strings.ToLower(u.Severity)) {
		return false
	}
	if r.KEVOnly && len(u.KEV) == 0 {
		return false
	}
	return r.RuleFilters.matches(u)
}

const ruleCols = `id, name, enabled, classifications, severities, kev_only, delay_hours, max_ring, speed,
	created_by, created_at, updated_by, updated_at, last_run_at, last_result,
	vendors, products, version_min, version_max, trigger, patch_tuesday_offset_days, patch_tuesday_tz,
	kev_fast_track, kev_max_ring`

func scanRule(sc interface{ Scan(...any) error }) (AutoApproveRule, error) {
	var r AutoApproveRule
	var cls, sev, vendors, products []byte
	err := sc.Scan(&r.ID, &r.Name, &r.Enabled, &cls, &sev, &r.KEVOnly, &r.DelayHours, &r.MaxRing, &r.Speed,
		&r.CreatedBy, &r.CreatedAt, &r.UpdatedBy, &r.UpdatedAt, &r.LastRunAt, &r.LastResult,
		&vendors, &products, &r.VersionMin, &r.VersionMax, &r.Trigger, &r.PatchTuesdayOffsetDays, &r.PatchTuesdayTZ,
		&r.KEVFastTrack, &r.KEVMaxRing)
	if err != nil {
		return r, err
	}
	_ = json.Unmarshal(vendors, &r.Vendors)
	_ = json.Unmarshal(products, &r.Products)
	r.Vendors, r.Products = nonNil(r.Vendors), nonNil(r.Products)
	_ = json.Unmarshal(cls, &r.Classifications)
	_ = json.Unmarshal(sev, &r.Severities)
	r.Classifications, r.Severities = nonNil(r.Classifications), nonNil(r.Severities)
	r.MaxRingName = rollout.RingName(int16(r.MaxRing))
	return r, nil
}

func listRulesTx(ctx context.Context, tx pgx.Tx, enabledOnly bool) ([]AutoApproveRule, error) {
	q := `select ` + ruleCols + ` from patch_auto_approve_rules`
	if enabledOnly {
		q += ` where enabled`
	}
	rows, err := tx.Query(ctx, q+` order by created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AutoApproveRule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListRules returns the tenant's auto-approve rules.
func (s *Service) ListRules(ctx context.Context, tenantID uuid.UUID) ([]AutoApproveRule, error) {
	var out []AutoApproveRule
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = listRulesTx(ctx, tx, false)
		return err
	})
	return out, err
}

// CreateRule adds a rule.
func (s *Service) CreateRule(ctx context.Context, tenantID uuid.UUID, actor string, in RuleInput) (AutoApproveRule, error) {
	if err := in.validate(); err != nil {
		return AutoApproveRule{}, err
	}
	var out AutoApproveRule
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := store.NewID()
		by := strings.TrimPrefix(actor, "user:")
		if _, err := tx.Exec(ctx, `
			insert into patch_auto_approve_rules (id, tenant_id, name, enabled, classifications, severities, kev_only,
				delay_hours, max_ring, speed, created_by, created_at, updated_by, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$11,$12)`,
			id, tenantID, in.Name, in.Enabled, mustJSON(in.Classifications), mustJSON(in.Severities), in.KEVOnly,
			in.DelayHours, in.MaxRing, in.Speed, by, s.now()); err != nil {
			return err
		}
		if err := saveRuleFilters(ctx, tx, id, in.RuleFilters); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.rule_created", ObjectType: "auto_approve_rule", ObjectID: id.String(),
			Details: ruleDetail(in)}); err != nil {
			return err
		}
		var err error
		out, err = scanRule(tx.QueryRow(ctx, `select `+ruleCols+` from patch_auto_approve_rules where id = $1`, id))
		return err
	})
	return out, err
}

func ruleDetail(in RuleInput) map[string]any {
	return map[string]any{"name": in.Name, "enabled": in.Enabled, "classifications": in.Classifications,
		"severities": in.Severities, "kev_only": in.KEVOnly, "delay_hours": in.DelayHours,
		"max_ring": in.MaxRing, "max_ring_name": rollout.RingName(int16(in.MaxRing)), "speed": in.Speed,
		"vendors": in.Vendors, "products": in.Products, "version_min": in.VersionMin, "version_max": in.VersionMax,
		"trigger": in.Trigger, "patch_tuesday_offset_days": in.PatchTuesdayOffsetDays, "patch_tuesday_tz": in.PatchTuesdayTZ,
		"kev_fast_track": in.KEVFastTrack, "kev_max_ring": in.KEVMaxRing}
}

// UpdateRule replaces a rule's settings (enabling or disabling it included).
func (s *Service) UpdateRule(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID, in RuleInput) (AutoApproveRule, error) {
	if err := in.validate(); err != nil {
		return AutoApproveRule{}, err
	}
	var out AutoApproveRule
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update patch_auto_approve_rules set name = $2, enabled = $3, classifications = $4, severities = $5,
				kev_only = $6, delay_hours = $7, max_ring = $8, speed = $9, updated_by = $10, updated_at = $11
			where id = $1`, id, in.Name, in.Enabled, mustJSON(in.Classifications), mustJSON(in.Severities), in.KEVOnly,
			in.DelayHours, in.MaxRing, in.Speed, strings.TrimPrefix(actor, "user:"), s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(ErrNotFound, "auto-approve rule %s", id)
		}
		if err := saveRuleFilters(ctx, tx, id, in.RuleFilters); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.rule_updated", ObjectType: "auto_approve_rule", ObjectID: id.String(),
			Details: ruleDetail(in)}); err != nil {
			return err
		}
		out, err = scanRule(tx.QueryRow(ctx, `select `+ruleCols+` from patch_auto_approve_rules where id = $1`, id))
		return err
	})
	return out, err
}

// DeleteRule removes a rule. What it already approved and deployed stays.
func (s *Service) DeleteRule(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := scanRule(tx.QueryRow(ctx, `select `+ruleCols+` from patch_auto_approve_rules where id = $1`, id))
		if noRows(err) {
			return errf(ErrNotFound, "auto-approve rule %s", id)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from patch_auto_approve_rules where id = $1`, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.rule_deleted", ObjectType: "auto_approve_rule", ObjectID: id.String(),
			Details: map[string]any{"name": r.Name}})
	})
}

// RuleOutcome is what one rule did to one patch in a pass.
type RuleOutcome struct {
	RuleID       uuid.UUID `json:"rule_id"`
	Rule         string    `json:"rule"`
	PackageID    string    `json:"package_id"`
	Approved     bool      `json:"approved"`
	DeploymentID string    `json:"deployment_id,omitempty"`
	Note         string    `json:"note,omitempty"`
}

// ruleActor is how a rule appears in approvals and the audit log.
func ruleActor(r AutoApproveRule) string { return "rule:" + r.Name }

// ApplyRules runs the tenant's enabled rules once.
func (s *Service) ApplyRules(ctx context.Context, tenantID uuid.UUID) ([]RuleOutcome, error) {
	var rules []AutoApproveRule
	if err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		rules, err = listRulesTx(ctx, tx, true)
		return err
	}); err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, nil
	}
	st, err := s.PatchState(ctx, tenantID, "")
	if err != nil {
		return nil, err
	}
	now := s.now()
	holds, err := s.activeRuleHolds(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var out []RuleOutcome
	taken := map[string]bool{}
	for _, rule := range rules {
		var mine []RuleOutcome
		for _, u := range st.Updates {
			if taken[u.PackageID] || !rule.matches(u) {
				continue
			}
			if u.Status != StatusNeeded && u.Status != StatusApproved {
				continue // installed, deploying, failed or deferred: a person's call
			}
			if u.PackageState == "quarantined" && contains(u.ApprovedBy, ruleActor(rule)) {
				continue // already counted as one approver; waiting for a person
			}
			arrived, ok := parseStamp(u.CreatedAt)
			if !ok || !rule.due(u, arrived, now) {
				continue
			}
			taken[u.PackageID] = true
			if h, held := holdFor(holds, u); held {
				// A hold stops every rule for this product or version. Say
				// so on the rule, once per pass, and approve nothing.
				mine = append(mine, RuleOutcome{RuleID: rule.ID, Rule: rule.Name, PackageID: u.PackageID,
					Note: "held: " + h.Reason})
				continue
			}
			o, err := s.applyRule(ctx, tenantID, rule, u)
			if err != nil {
				o.Note = "failed: " + err.Error()
			}
			mine = append(mine, o)
		}
		if err := s.recordRuleRun(ctx, tenantID, rule, mine); err != nil {
			return out, err
		}
		out = append(out, mine...)
	}
	return out, nil
}

// applyRule approves and deploys one patch under a rule.
func (s *Service) applyRule(ctx context.Context, tenantID uuid.UUID, rule AutoApproveRule, u UpdateRow) (RuleOutcome, error) {
	o := RuleOutcome{RuleID: rule.ID, Rule: rule.Name, PackageID: u.PackageID}
	actor := ruleActor(rule)
	reason := fmt.Sprintf("auto-approve rule %q (written by %s)", rule.Name, rule.CreatedBy)
	if u.PackageState == "quarantined" {
		p, err := s.SetPackageState(ctx, tenantID, actor, u.PackageID, "approve", reason, s.PublishFunc(tenantID))
		if err != nil {
			return o, err
		}
		if p.State != "approved" {
			o.Note = fmt.Sprintf("approved as one of %d approvers; waiting for a person", p.ApprovalsRequired)
			return o, nil
		}
	}
	o.Approved = true
	limit, speed := rule.MaxRing, rule.Speed
	fastTrack := rule.KEVFastTrack && len(u.KEV) > 0
	if fastTrack {
		// Known exploited: the emergency ring speed, as far as the rule's
		// KEV ring, never narrower than its usual one.
		speed, limit = rollout.SpeedEmergency, max(rule.MaxRing, rule.KEVMaxRing)
		o.Note = "known-exploited fast track"
	}
	n := NewDeployment{
		PackageID: u.PackageID, Name: truncate("Auto: "+u.Title, 200), RingMode: RingModeFleet, Speed: speed,
		AutoRingLimit: &limit, MaxFailurePct: 10, MaxRetries: 2,
		// A week to install, deferrable by the user until then; restarts
		// follow the tenant's reboot policy, or wait for the deadline.
		Deadline:     s.now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339),
		RebootPolicy: "at_deadline",
	}
	if err := n.validate(); err != nil {
		return o, err
	}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var other string
		e := tx.QueryRow(ctx, `select deployment_id from patch_deployments
			where package_id = $1 and operation = 'install' and state in ('pending_approval','active','paused') limit 1`,
			u.PackageID).Scan(&other)
		if e == nil {
			o.DeploymentID, o.Note = other, "already deploying"
			return nil
		} else if !noRows(e) {
			return e
		}
		d, err := s.createDeploymentTx(ctx, tx, tenantID, "system:auto-approve", n)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update patch_deployments set source = 'rule', rule_id = $2 where deployment_id = $1`,
			d.DeploymentID, rule.ID); err != nil {
			return err
		}
		o.DeploymentID = d.DeploymentID
		started, err := s.approveAs(ctx, tx, tenantID, d, []Approval{{By: actor, Reason: reason}})
		if err != nil {
			return err
		}
		if !started {
			o.Note = "deployment created; the deployment two-person rule needs a person to approve it"
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.rule_applied", ObjectType: "auto_approve_rule", ObjectID: rule.ID.String(),
			PackageID: u.PackageID, Details: map[string]any{"deployment_id": d.DeploymentID, "started": started,
				"max_ring": limit, "speed": speed, "kev": len(u.KEV) > 0, "kev_fast_track": fastTrack,
				"trigger": rule.Trigger, "vendors": rule.Vendors, "products": rule.Products}})
	})
	return o, err
}

// approveAs records approvals on a deployment that is waiting for them and
// starts it when they meet its requirement. It reports whether it started.
func (s *Service) approveAs(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment, approvals []Approval) (bool, error) {
	now := s.nowStr()
	for i := range approvals {
		approvals[i].At = now
		if _, err := tx.Exec(ctx, `
			insert into patch_deployment_approvals (tenant_id, deployment_id, approver, reason, at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id, deployment_id, approver) do nothing`,
			tenantID, d.DeploymentID, approvals[i].By, truncate(approvals[i].Reason, 500)); err != nil {
			return false, err
		}
	}
	need := d.ApprovalsRequired
	if need < 1 {
		need = 1
	}
	humans, total, err := s.approverTally(ctx, tx, d)
	if err != nil {
		return false, err
	}
	// A rule's own vote is a standing authorization, not a person: it starts the
	// default one-approval requirement, but for a two-person requirement it
	// waits for people instead of counting the rule as one of them.
	if !mayStart(need, total, humans) {
		_, err := tx.Exec(ctx, `update patch_deployments set state_reason = $2, updated_at = $3 where deployment_id = $1`,
			d.DeploymentID, startWaitReason(need, total, humans), now)
		return false, err
	}
	return true, s.activateDeployment(ctx, tx, tenantID, d, approvals)
}

func (s *Service) recordRuleRun(ctx context.Context, tenantID uuid.UUID, rule AutoApproveRule, did []RuleOutcome) error {
	if len(did) == 0 {
		// Nothing to say; do not churn the row every minute.
		return nil
	}
	parts := make([]string, 0, len(did))
	for _, o := range did {
		switch {
		case o.Note != "" && o.DeploymentID != "":
			parts = append(parts, o.PackageID+": "+o.Note+" ("+o.DeploymentID+")")
		case o.Note != "":
			parts = append(parts, o.PackageID+": "+o.Note)
		case o.DeploymentID != "":
			parts = append(parts, o.PackageID+": deploying ("+o.DeploymentID+")")
		default:
			parts = append(parts, o.PackageID+": approved")
		}
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update patch_auto_approve_rules set last_run_at = $2, last_result = $3 where id = $1`,
			rule.ID, s.now(), truncate(strings.Join(parts, "; "), 2000))
		return err
	})
}
