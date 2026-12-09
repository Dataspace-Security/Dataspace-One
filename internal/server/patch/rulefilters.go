package patch

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Auto-approval narrowed by vendor, product and version, timed by Patch
// Tuesday, fast-tracked for known-exploited fixes, and stopped by holds
// (PRD 44). Everything a rule does is still recorded under its own name
// ("rule:<name>") on the approval, the deployment and the audit row; the
// filters, the trigger and a fast track are in that audit detail.

// Rule triggers.
const (
	TriggerArrival      = "arrival"
	TriggerPatchTuesday = "patch_tuesday"
)

func (f *RuleFilters) validate() []string {
	var errs []string
	clean := func(in []string, what string) []string {
		out := []string{}
		for _, v := range in {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			if len(v) > 120 {
				errs = append(errs, what+" names are at most 120 characters")
				continue
			}
			if !containsFold(out, v) {
				out = append(out, v)
			}
		}
		if len(out) > 50 {
			errs = append(errs, "at most 50 "+what+"s per rule")
		}
		return out
	}
	f.Vendors, f.Products = clean(f.Vendors, "vendor"), clean(f.Products, "product")
	f.VersionMin, f.VersionMax = strings.TrimSpace(f.VersionMin), strings.TrimSpace(f.VersionMax)
	if len(f.VersionMin) > 64 || len(f.VersionMax) > 64 {
		errs = append(errs, "versions are at most 64 characters")
	}
	if f.VersionMin != "" && f.VersionMax != "" && store.CompareVersions(f.VersionMin, f.VersionMax) > 0 {
		errs = append(errs, "version_min is above version_max")
	}
	if f.Trigger == "" {
		f.Trigger = TriggerArrival
	}
	if f.Trigger != TriggerArrival && f.Trigger != TriggerPatchTuesday {
		errs = append(errs, "trigger must be arrival or patch_tuesday")
	}
	if f.PatchTuesdayOffsetDays < 0 || f.PatchTuesdayOffsetDays > 27 {
		errs = append(errs, "patch_tuesday_offset_days must be 0-27")
	}
	f.PatchTuesdayTZ = zoneOrUTC(strings.TrimSpace(f.PatchTuesdayTZ))
	if _, err := time.LoadLocation(f.PatchTuesdayTZ); err != nil {
		errs = append(errs, fmt.Sprintf("unknown timezone %q", f.PatchTuesdayTZ))
	}
	if f.KEVMaxRing < 0 || f.KEVMaxRing >= len(fleetRingNames) {
		errs = append(errs, "kev_max_ring must be 0 (pilot) to 4 (general)")
	}
	return errs
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// matches applies the vendor, product and version filters.
func (f RuleFilters) matches(u UpdateRow) bool {
	if len(f.Vendors) > 0 && !containsFold(f.Vendors, strings.TrimSpace(u.Vendor)) {
		return false
	}
	if len(f.Products) > 0 {
		title := strings.ToLower(u.Title)
		hit := false
		for _, p := range f.Products {
			if strings.Contains(title, strings.ToLower(p)) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if f.VersionMin != "" && (u.Version == "" || store.CompareVersions(u.Version, f.VersionMin) < 0) {
		return false
	}
	if f.VersionMax != "" && (u.Version == "" || store.CompareVersions(u.Version, f.VersionMax) > 0) {
		return false
	}
	return true
}

// PatchTuesday is the second Tuesday of the month, at midnight in loc.
func PatchTuesday(year int, month time.Month, loc *time.Location) time.Time {
	first := time.Date(year, month, 1, 0, 0, 0, 0, loc)
	offset := (int(time.Tuesday) - int(first.Weekday()) + 7) % 7
	return first.AddDate(0, 0, offset+7)
}

// patchTuesdayTrigger is when a patch that arrived at `arrived` becomes
// due: the first Patch Tuesday plus offset that is after its arrival.
func patchTuesdayTrigger(arrived time.Time, offsetDays int, loc *time.Location) time.Time {
	a := arrived.In(loc)
	t := PatchTuesday(a.Year(), a.Month(), loc).AddDate(0, 0, offsetDays)
	if !t.After(a) {
		next := a.AddDate(0, 0, 1-a.Day()).AddDate(0, 1, 0)
		t = PatchTuesday(next.Year(), next.Month(), loc).AddDate(0, 0, offsetDays)
	}
	return t
}

// due reports whether the rule's timing has come for a patch.
func (r AutoApproveRule) due(u UpdateRow, arrived, now time.Time) bool {
	if r.KEVFastTrack && len(u.KEV) > 0 {
		return true // known exploited: no waiting
	}
	if r.Trigger == TriggerPatchTuesday {
		loc, err := time.LoadLocation(zoneOrUTC(r.PatchTuesdayTZ))
		if err != nil {
			return false
		}
		return !now.Before(patchTuesdayTrigger(arrived, r.PatchTuesdayOffsetDays, loc))
	}
	return now.Sub(arrived) >= time.Duration(r.DelayHours)*time.Hour
}

func saveRuleFilters(ctx context.Context, tx pgx.Tx, id uuid.UUID, f RuleFilters) error {
	_, err := tx.Exec(ctx, `update patch_auto_approve_rules set vendors = $2, products = $3, version_min = $4,
		version_max = $5, trigger = $6, patch_tuesday_offset_days = $7, patch_tuesday_tz = $8,
		kev_fast_track = $9, kev_max_ring = $10 where id = $1`,
		id, mustJSON(nonNil(f.Vendors)), mustJSON(nonNil(f.Products)), f.VersionMin, f.VersionMax, f.Trigger,
		f.PatchTuesdayOffsetDays, f.PatchTuesdayTZ, f.KEVFastTrack, f.KEVMaxRing)
	return err
}

// RuleHold stops every rule for a vendor, a product, or one version of it.
type RuleHold struct {
	ID        uuid.UUID  `json:"id"`
	Vendor    string     `json:"vendor"`
	Product   string     `json:"product"`
	Version   string     `json:"version"`
	Reason    string     `json:"reason"`
	Until     *time.Time `json:"until,omitempty"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
}

func (h RuleHold) matches(u UpdateRow) bool {
	if h.Vendor != "" && !strings.EqualFold(h.Vendor, strings.TrimSpace(u.Vendor)) {
		return false
	}
	if h.Product != "" && !strings.Contains(strings.ToLower(u.Title), strings.ToLower(h.Product)) {
		return false
	}
	if h.Version != "" && store.CompareVersions(h.Version, u.Version) != 0 {
		return false
	}
	return true
}

func holdFor(holds []RuleHold, u UpdateRow) (RuleHold, bool) {
	for _, h := range holds {
		if h.matches(u) {
			return h, true
		}
	}
	return RuleHold{}, false
}

const holdCols = `id, vendor, product, version, reason, until, created_by, created_at`

func scanHold(sc interface{ Scan(...any) error }) (RuleHold, error) {
	var h RuleHold
	err := sc.Scan(&h.ID, &h.Vendor, &h.Product, &h.Version, &h.Reason, &h.Until, &h.CreatedBy, &h.CreatedAt)
	return h, err
}

// ListRuleHolds returns every hold, active or expired.
func (s *Service) ListRuleHolds(ctx context.Context, tenantID uuid.UUID) ([]RuleHold, error) {
	out := []RuleHold{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+holdCols+` from patch_rule_holds order by created_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			h, err := scanHold(rows)
			if err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Service) activeRuleHolds(ctx context.Context, tenantID uuid.UUID) ([]RuleHold, error) {
	all, err := s.ListRuleHolds(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := all[:0]
	for _, h := range all {
		if h.Until == nil || h.Until.After(now) {
			out = append(out, h)
		}
	}
	return out, nil
}

// CreateRuleHold adds a hold.
func (s *Service) CreateRuleHold(ctx context.Context, tenantID uuid.UUID, actor string, h RuleHold) (RuleHold, error) {
	h.Vendor, h.Product, h.Version = strings.TrimSpace(h.Vendor), strings.TrimSpace(h.Product), strings.TrimSpace(h.Version)
	h.Reason = strings.TrimSpace(h.Reason)
	if h.Vendor == "" && h.Product == "" {
		return RuleHold{}, errf(ErrInvalid, "a hold names a vendor or a product")
	}
	if h.Reason == "" || len(h.Reason) > 500 || len(h.Vendor) > 120 || len(h.Product) > 120 || len(h.Version) > 64 {
		return RuleHold{}, errf(ErrInvalid, "a reason (1-500 characters) is required; vendor and product up to 120, version up to 64")
	}
	var out RuleHold
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanHold(tx.QueryRow(ctx, `insert into patch_rule_holds (id, tenant_id, vendor, product, version, reason, until, created_by)
			values ($1,$2,$3,$4,$5,$6,$7,$8) returning `+holdCols,
			store.NewID(), tenantID, h.Vendor, h.Product, h.Version, h.Reason, h.Until, actor))
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.rule_hold_created", ObjectType: "rule_hold",
			ObjectID: out.ID.String(), Details: map[string]any{"vendor": h.Vendor, "product": h.Product, "version": h.Version,
				"reason": h.Reason, "until": h.Until}})
	})
	return out, err
}

// DeleteRuleHold lifts a hold.
func (s *Service) DeleteRuleHold(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		h, err := scanHold(tx.QueryRow(ctx, `delete from patch_rule_holds where id = $1 returning `+holdCols, id))
		if noRows(err) {
			return errf(ErrNotFound, "hold %s", id)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.rule_hold_lifted", ObjectType: "rule_hold",
			ObjectID: id.String(), Details: map[string]any{"vendor": h.Vendor, "product": h.Product, "version": h.Version}})
	})
}
