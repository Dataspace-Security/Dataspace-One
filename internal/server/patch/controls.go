package patch

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The register of compensating controls.
//
// Some vulnerabilities cannot be patched yet: the vendor has no fix, the fix
// breaks a line-of-business application, the machine runs a controller that
// may not be touched. What an auditor accepts instead is a record of what was
// done about it (the machine is on an isolated network, the vulnerable feature
// is switched off), on which machines, who answers for it and when it is
// looked at again. That record is this register.
//
// A control counts for compliance only while it is active and its review date
// has not passed: an overdue control is shown as overdue and the patch it
// covered counts as missing again, so the register cannot quietly turn into a
// list of permanent excuses.

// Control kinds.
var controlKinds = map[string]string{
	"isolated_network": "Isolated network",
	"app_disabled":     "Application disabled or removed",
	"feature_disabled": "Vulnerable feature disabled",
	"firewall_rule":    "Firewall rule blocks the attack path",
	"virtual_patch":    "Virtual patch (IPS / WAF rule)",
	"extra_monitoring": "Extra monitoring",
	"other":            "Other",
}

// ControlKinds lists the kinds a control may be, with their labels.
func ControlKinds() map[string]string {
	out := make(map[string]string, len(controlKinds))
	for k, v := range controlKinds {
		out[k] = v
	}
	return out
}

// CompensatingControl is one register entry.
type CompensatingControl struct {
	ID          uuid.UUID `json:"id"`
	CVE         string    `json:"cve"`
	PackageID   string    `json:"package_id"`
	EndpointIDs []string  `json:"endpoint_ids"`
	Control     string    `json:"control"`
	Description string    `json:"description"`
	Owner       string    `json:"owner"`
	// ReviewDate is YYYY-MM-DD.
	ReviewDate   string     `json:"review_date"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	RetiredAt    *time.Time `json:"retired_at,omitempty"`
	RetiredBy    string     `json:"retired_by,omitempty"`
	RetireReason string     `json:"retire_reason,omitempty"`
	// Status is active, review_overdue or retired, as of now.
	Status string `json:"status"`
	// Devices is how many machines the control covers that still miss the
	// patch (filled by the Patches page read).
	Devices int `json:"devices"`
}

// ControlInput is what an operator writes.
type ControlInput struct {
	CVE         string   `json:"cve"`
	PackageID   string   `json:"package_id"`
	EndpointIDs []string `json:"endpoint_ids"`
	Control     string   `json:"control"`
	Description string   `json:"description"`
	Owner       string   `json:"owner"`
	ReviewDate  string   `json:"review_date"`
}

func (in *ControlInput) validate(now time.Time) error {
	var errs []string
	in.CVE = strings.TrimSpace(in.CVE)
	in.PackageID = strings.TrimSpace(in.PackageID)
	if in.CVE != "" {
		c, ok := NormalizeCVE(in.CVE)
		if !ok {
			errs = append(errs, "cve must look like CVE-YYYY-NNNN")
		}
		in.CVE = c
	}
	if in.CVE == "" && in.PackageID == "" {
		errs = append(errs, "name the CVE or the patch the control stands in for")
	}
	if _, ok := controlKinds[in.Control]; !ok {
		errs = append(errs, "control must be one of isolated_network, app_disabled, feature_disabled, firewall_rule, virtual_patch, extra_monitoring, other")
	}
	in.Owner = strings.TrimSpace(in.Owner)
	if in.Owner == "" || len(in.Owner) > 200 {
		errs = append(errs, "an owner (1-200 characters) is required")
	}
	in.Description = truncate(strings.TrimSpace(in.Description), 2000)
	if in.Control == "other" && in.Description == "" {
		errs = append(errs, "say what the control is when it is \"other\"")
	}
	rd, err := time.Parse("2006-01-02", strings.TrimSpace(in.ReviewDate))
	switch {
	case err != nil:
		errs = append(errs, "review_date must be YYYY-MM-DD")
	case rd.Before(dayOf(now)):
		errs = append(errs, "the review date cannot be in the past")
	case rd.After(dayOf(now).AddDate(1, 0, 0)):
		// A year is the longest an auditor will take "we will look again".
		errs = append(errs, "the review date must be within a year")
	}
	in.ReviewDate = rd.Format("2006-01-02")
	seen := map[string]bool{}
	ids := []string{}
	for _, id := range in.EndpointIDs {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, truncate(id, 128))
		}
	}
	if len(ids) > 10000 {
		errs = append(errs, "at most 10000 devices per control")
	}
	in.EndpointIDs = ids
	if len(errs) > 0 {
		return errf(ErrInvalid, "%s", strings.Join(errs, "; "))
	}
	return nil
}

// dayOf is the UTC calendar day of t.
func dayOf(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

const controlCols = `id, cve_id, package_id, endpoint_ids, control, description, owner,
	to_char(review_date, 'YYYY-MM-DD'), created_by, created_at, updated_at, retired_at, retired_by, retire_reason`

func scanControl(sc interface{ Scan(...any) error }, now time.Time) (CompensatingControl, error) {
	var c CompensatingControl
	var eps []byte
	err := sc.Scan(&c.ID, &c.CVE, &c.PackageID, &eps, &c.Control, &c.Description, &c.Owner, &c.ReviewDate,
		&c.CreatedBy, &c.CreatedAt, &c.UpdatedAt, &c.RetiredAt, &c.RetiredBy, &c.RetireReason)
	if err != nil {
		return c, err
	}
	_ = json.Unmarshal(eps, &c.EndpointIDs)
	c.EndpointIDs = nonNil(c.EndpointIDs)
	c.Status = controlStatus(c, now)
	return c, nil
}

func controlStatus(c CompensatingControl, now time.Time) string {
	if c.RetiredAt != nil {
		return "retired"
	}
	rd, err := time.Parse("2006-01-02", c.ReviewDate)
	if err != nil || rd.Before(dayOf(now)) {
		return "review_overdue"
	}
	return "active"
}

// covers reports whether an active control stands in for package p (whose
// CVEs are cves) on endpoint ep.
func (c CompensatingControl) covers(p Package, cves []string, ep string) bool {
	if c.Status != "active" {
		return false
	}
	match := c.PackageID != "" && c.PackageID == p.PackageID
	if !match && c.CVE != "" {
		for _, x := range cves {
			if x == c.CVE {
				match = true
				break
			}
		}
	}
	if !match {
		return false
	}
	if len(c.EndpointIDs) == 0 {
		return true
	}
	for _, id := range c.EndpointIDs {
		if id == ep {
			return true
		}
	}
	return false
}

// listControls returns the register, newest first.
func (s *Service) listControls(ctx context.Context, tx pgx.Tx, includeRetired bool) ([]CompensatingControl, error) {
	q := `select ` + controlCols + ` from patch_compensating_controls`
	if !includeRetired {
		q += ` where retired_at is null`
	}
	rows, err := tx.Query(ctx, q+` order by created_at desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CompensatingControl{}
	now := s.now()
	for rows.Next() {
		c, err := scanControl(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListControls returns the register (retired entries too when asked).
func (s *Service) ListControls(ctx context.Context, tenantID uuid.UUID, includeRetired bool) ([]CompensatingControl, error) {
	var out []CompensatingControl
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = s.listControls(ctx, tx, includeRetired)
		return err
	})
	return out, err
}

// CreateControl adds an entry to the register.
func (s *Service) CreateControl(ctx context.Context, tenantID uuid.UUID, actor string, in ControlInput) (CompensatingControl, error) {
	if err := in.validate(s.now()); err != nil {
		return CompensatingControl{}, err
	}
	var out CompensatingControl
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if in.PackageID != "" {
			if _, err := getPackage(ctx, tx, in.PackageID); err != nil {
				return err
			}
		}
		id := store.NewID()
		if _, err := tx.Exec(ctx, `
			insert into patch_compensating_controls (id, tenant_id, cve_id, package_id, endpoint_ids, control,
				description, owner, review_date, created_by, created_at, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9::date,$10,$11,$11)`,
			id, tenantID, in.CVE, in.PackageID, mustJSON(in.EndpointIDs), in.Control, in.Description, in.Owner,
			in.ReviewDate, strings.TrimPrefix(actor, "user:"), s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.control_created", ObjectType: "compensating_control", ObjectID: id.String(),
			PackageID: in.PackageID, Details: map[string]any{"cve": in.CVE, "control": in.Control, "owner": in.Owner,
				"review_date": in.ReviewDate, "devices": len(in.EndpointIDs)}}); err != nil {
			return err
		}
		var err error
		out, err = scanControl(tx.QueryRow(ctx, `select `+controlCols+` from patch_compensating_controls where id = $1`, id), s.now())
		return err
	})
	return out, err
}

// UpdateControl changes an active entry: a new review date after the review,
// a new owner, a different set of machines.
func (s *Service) UpdateControl(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID, in ControlInput) (CompensatingControl, error) {
	if err := in.validate(s.now()); err != nil {
		return CompensatingControl{}, err
	}
	var out CompensatingControl
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		before, err := scanControl(tx.QueryRow(ctx, `select `+controlCols+` from patch_compensating_controls where id = $1 for update`, id), s.now())
		if noRows(err) {
			return errf(ErrNotFound, "compensating control %s", id)
		}
		if err != nil {
			return err
		}
		if before.RetiredAt != nil {
			return errf(ErrConflict, "this control was retired; record a new one")
		}
		if _, err := tx.Exec(ctx, `
			update patch_compensating_controls set cve_id = $2, package_id = $3, endpoint_ids = $4, control = $5,
				description = $6, owner = $7, review_date = $8::date, updated_at = $9
			where id = $1`, id, in.CVE, in.PackageID, mustJSON(in.EndpointIDs), in.Control, in.Description,
			in.Owner, in.ReviewDate, s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.control_updated", ObjectType: "compensating_control", ObjectID: id.String(),
			PackageID: in.PackageID, Details: map[string]any{"cve": in.CVE, "control": in.Control, "owner": in.Owner,
				"review_date": in.ReviewDate, "previous_review_date": before.ReviewDate, "devices": len(in.EndpointIDs)}}); err != nil {
			return err
		}
		out, err = scanControl(tx.QueryRow(ctx, `select `+controlCols+` from patch_compensating_controls where id = $1`, id), s.now())
		return err
	})
	return out, err
}

// RetireControl ends an entry (the patch was installed, or the control was
// removed). It stays in the register as history.
func (s *Service) RetireControl(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID, reason string) (CompensatingControl, error) {
	if err := requireReason(reason); err != nil {
		return CompensatingControl{}, err
	}
	var out CompensatingControl
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update patch_compensating_controls set retired_at = $2, retired_by = $3, retire_reason = $4, updated_at = $2
			where id = $1 and retired_at is null`, id, s.now(), strings.TrimPrefix(actor, "user:"), truncate(reason, 500))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(ErrNotFound, "no active compensating control %s", id)
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.control_retired", ObjectType: "compensating_control",
			ObjectID: id.String(), Details: map[string]any{"reason": reason}}); err != nil {
			return err
		}
		out, err = scanControl(tx.QueryRow(ctx, `select `+controlCols+` from patch_compensating_controls where id = $1`, id), s.now())
		return err
	})
	return out, err
}
