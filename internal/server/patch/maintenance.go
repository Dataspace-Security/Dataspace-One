package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaintenanceWindow is one group (or fleet-wide) maintenance window.
type MaintenanceWindow struct {
	ID             uuid.UUID  `json:"id"`
	TenantID       uuid.UUID  `json:"tenant_id"`
	GroupID        *uuid.UUID `json:"group_id,omitempty"`
	Name           string     `json:"name"`
	Days           []string   `json:"days"`
	WindowStart    string     `json:"window_start"`
	WindowEnd      string     `json:"window_end"`
	Timezone       string     `json:"timezone"`
	RestartAllowed bool       `json:"restart_allowed"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Validate rejects impossible values.
func (m MaintenanceWindow) Validate() error {
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" {
		return errf(ErrInvalid, "name is required")
	}
	if len(m.Days) == 0 {
		return errf(ErrInvalid, "at least one day is required")
	}
	validDays := map[string]bool{
		"mon": true, "tue": true, "wed": true, "thu": true,
		"fri": true, "sat": true, "sun": true,
	}
	for _, d := range m.Days {
		if !validDays[strings.ToLower(d)] {
			return errf(ErrInvalid, "invalid day %q; use mon-sun", d)
		}
	}
	if !hhmm.MatchString(m.WindowStart) || !hhmm.MatchString(m.WindowEnd) {
		return errf(ErrInvalid, "window times must be HH:MM")
	}
	if m.Timezone == "" {
		m.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(m.Timezone); err != nil {
		return errf(ErrInvalid, "unknown timezone %q", m.Timezone)
	}
	return nil
}

const mwCols = `id, tenant_id, group_id, name, days, window_start, window_end,
	timezone, restart_allowed, created_by, created_at, updated_at`

func scanMaintenanceWindow(sc interface{ Scan(...any) error }) (MaintenanceWindow, error) {
	var m MaintenanceWindow
	var daysJSON []byte
	var gid *uuid.UUID
	err := sc.Scan(&m.ID, &m.TenantID, &gid, &m.Name, &daysJSON, &m.WindowStart, &m.WindowEnd,
		&m.Timezone, &m.RestartAllowed, &m.CreatedBy, &m.CreatedAt, &m.UpdatedAt)
	if err != nil {
		return m, err
	}
	if gid != nil {
		m.GroupID = gid
	}
	if daysJSON != nil {
		_ = json.Unmarshal(daysJSON, &m.Days)
	}
	if m.Days == nil {
		m.Days = []string{}
	}
	return m, nil
}

// ListMaintenanceWindows returns every window for the tenant, optionally
// filtered to a single group (pass groupID to filter; nil returns all).
func (s *Service) ListMaintenanceWindows(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) ([]MaintenanceWindow, error) {
	var out []MaintenanceWindow
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select ` + mwCols + ` from patch_maintenance_windows where tenant_id = $1`
		args := []any{tenantID}
		if groupID != nil {
			q += ` and group_id = $2`
			args = append(args, *groupID)
		}
		q += ` order by (group_id is null), created_at`
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanMaintenanceWindow(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// CreateMaintenanceWindow inserts a new window.
func (s *Service) CreateMaintenanceWindow(ctx context.Context, tenantID uuid.UUID, actor string, m MaintenanceWindow) (MaintenanceWindow, error) {
	if err := m.Validate(); err != nil {
		return MaintenanceWindow{}, err
	}
	var out MaintenanceWindow
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := store.NewID()
		var gid *uuid.UUID
		if m.GroupID != nil {
			gid = m.GroupID
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_maintenance_windows (`+mwCols+`)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			id, tenantID, gid, m.Name, mustJSON(m.Days), m.WindowStart, m.WindowEnd,
			m.Timezone, m.RestartAllowed, strings.TrimPrefix(actor, "user:"), s.now(), s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.maintenance_window_created",
			ObjectType: "maintenance_window", ObjectID: id.String(),
			Details: map[string]any{"name": m.Name, "days": m.Days, "window": m.WindowStart + "-" + m.WindowEnd}}); err != nil {
			return err
		}
		var err error
		out, err = scanMaintenanceWindow(tx.QueryRow(ctx, `select `+mwCols+` from patch_maintenance_windows where id = $1`, id))
		return err
	})
	return out, err
}

// UpdateMaintenanceWindow changes an existing window.
func (s *Service) UpdateMaintenanceWindow(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID, m MaintenanceWindow) (MaintenanceWindow, error) {
	if err := m.Validate(); err != nil {
		return MaintenanceWindow{}, err
	}
	var out MaintenanceWindow
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		before, err := scanMaintenanceWindow(tx.QueryRow(ctx, `select `+mwCols+` from patch_maintenance_windows where id = $1 for update`, id))
		if noRows(err) {
			return errf(ErrNotFound, "maintenance window %s", id)
		}
		if err != nil {
			return err
		}
		var gid *uuid.UUID
		if m.GroupID != nil {
			gid = m.GroupID
		}
		if _, err := tx.Exec(ctx, `
			update patch_maintenance_windows set group_id = $2, name = $3, days = $4,
				window_start = $5, window_end = $6, timezone = $7, restart_allowed = $8,
				updated_at = $9
			where id = $1`,
			id, gid, m.Name, mustJSON(m.Days), m.WindowStart, m.WindowEnd,
			m.Timezone, m.RestartAllowed, s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.maintenance_window_updated",
			ObjectType: "maintenance_window", ObjectID: id.String(),
			Details: map[string]any{"name": m.Name, "window": m.WindowStart + "-" + m.WindowEnd,
				"previous_window": before.WindowStart + "-" + before.WindowEnd}}); err != nil {
			return err
		}
		out, err = scanMaintenanceWindow(tx.QueryRow(ctx, `select `+mwCols+` from patch_maintenance_windows where id = $1`, id))
		return err
	})
	return out, err
}

// DeleteMaintenanceWindow removes a window permanently.
func (s *Service) DeleteMaintenanceWindow(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		m, err := scanMaintenanceWindow(tx.QueryRow(ctx, `select `+mwCols+` from patch_maintenance_windows where id = $1 for update`, id))
		if noRows(err) {
			return errf(ErrNotFound, "maintenance window %s", id)
		}
		if _, err := tx.Exec(ctx, `delete from patch_maintenance_windows where id = $1`, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.maintenance_window_deleted",
			ObjectType: "maintenance_window", ObjectID: id.String(),
			Details: map[string]any{"name": m.Name}})
	})
}

// InWindow reports whether the current time (in the window's timezone) falls
// on one of the configured days and between window_start and window_end.
func (m MaintenanceWindow) InWindow(now time.Time) bool {
	if len(m.Days) == 0 {
		return false
	}
	loc, err := time.LoadLocation(zoneOrUTC(m.Timezone))
	if err != nil {
		// An unknown zone must not be read as UTC: that would start an
		// install on the wrong calendar.
		return false
	}
	local := now.In(loc)
	day := strings.ToLower(local.Weekday().String()[:3])
	for _, d := range m.Days {
		if strings.EqualFold(d, day) {
			goto dayMatch
		}
	}
	return false
dayMatch:
	hhmmFn := func(t time.Time) int { return t.Hour()*60 + t.Minute() }
	start := parseHHMM(m.WindowStart)
	end := parseHHMM(m.WindowEnd)
	nowMin := hhmmFn(local)
	if start <= end {
		return nowMin >= start && nowMin < end
	}
	// Overnight window (e.g. 22:00-02:00).
	return nowMin >= start || nowMin < end
}

func zoneOrUTC(tz string) string {
	if strings.TrimSpace(tz) == "" {
		return "UTC"
	}
	return tz
}

func dayListed(days []string, day string) bool {
	for _, d := range days {
		if strings.EqualFold(strings.TrimSpace(d), day) {
			return true
		}
	}
	return false
}

// NextOpen is the next time this window changes, on its own calendar.
// When now is inside the window, open is true and at is when it closes.
// Otherwise at is the next start. ok is false when the timezone cannot be
// loaded or the window has no days.
func (m MaintenanceWindow) NextOpen(now time.Time) (at time.Time, open, ok bool) {
	loc, err := time.LoadLocation(zoneOrUTC(m.Timezone))
	if err != nil || len(m.Days) == 0 {
		return time.Time{}, false, false
	}
	local := now.In(loc)
	startMin := parseHHMM(m.WindowStart)
	endMin := parseHHMM(m.WindowEnd)
	if m.InWindow(now) {
		end := time.Date(local.Year(), local.Month(), local.Day(), endMin/60, endMin%60, 0, 0, loc)
		if !end.After(local) {
			end = end.Add(24 * time.Hour)
		}
		return end, true, true
	}
	for i := 0; i < 8; i++ {
		day := local.AddDate(0, 0, i)
		name := strings.ToLower(day.Weekday().String()[:3])
		if !dayListed(m.Days, name) {
			continue
		}
		start := time.Date(day.Year(), day.Month(), day.Day(), startMin/60, startMin%60, 0, 0, loc)
		if start.After(local) {
			return start, false, true
		}
	}
	return time.Time{}, false, false
}

// holdOutsideWindow is true when a non-emergency install must wait.
// An emergency deployment is the audited bypass; no window means nothing to wait for.
func (d Deployment) windowHold(now time.Time) bool {
	if d.Emergency || d.WindowStart == "" || d.WindowEnd == "" {
		return false
	}
	days := d.WindowDays
	if len(days) == 0 {
		days = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
	}
	mw := MaintenanceWindow{
		ID:          uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"),
		WindowStart: d.WindowStart, WindowEnd: d.WindowEnd,
		Days: days, Timezone: d.WindowTZ,
	}
	return holdOutsideWindow(mw, now, false)
}

// holdOutsideWindow is true when a non-emergency install must wait.
// An emergency deployment is the audited bypass; no window means nothing to wait for.
func holdOutsideWindow(mw MaintenanceWindow, now time.Time, emergency bool) bool {
	if emergency || mw.ID == uuid.Nil {
		return false
	}
	return !mw.InWindow(now)
}

func parseHHMM(s string) int {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil {
		return 0
	}
	return h*60 + m
}

// nextWindowFor is the sentence the device page shows: the next open or the
// close, in the window's timezone. Nil when this device has no window.
func (s *Service) nextWindowFor(ctx context.Context, tenantID uuid.UUID, endpointID string) (*NextWindow, error) {
	mw, err := s.windowForEndpoint(ctx, tenantID, endpointID)
	if err != nil || mw.ID == uuid.Nil {
		return nil, err
	}
	at, open, ok := mw.NextOpen(s.now())
	if !ok {
		return nil, nil
	}
	zone := zoneOrUTC(mw.Timezone)
	clock := at.Format("Mon 15:04")
	label := clock + " " + zone
	if open {
		label = "Open until " + at.Format("15:04") + " " + zone
	}
	return &NextWindow{
		Name: mw.Name, Timezone: zone, Open: open,
		At: at.Format(time.RFC3339), Label: label,
	}, nil
}

// windowForEndpoint is the window that governs one device: its group's window,
// or the fleet window when the device is in no group.
func (s *Service) windowForEndpoint(ctx context.Context, tenantID uuid.UUID, endpointID string) (MaintenanceWindow, error) {
	var groupID uuid.UUID
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var raw string
		err := tx.QueryRow(ctx, `
			select coalesce(device_group_id::text, '00000000-0000-0000-0000-000000000000')
			from devices where id::text = $1`, endpointID).Scan(&raw)
		if noRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		groupID, err = uuid.Parse(raw)
		return err
	})
	if err != nil {
		return MaintenanceWindow{}, err
	}
	return s.GetEffectiveMaintenanceWindow(ctx, tenantID, groupID)
}

// GetEffectiveMaintenanceWindow returns the group-specific window if one is
// configured, otherwise the fleet default (group_id IS NULL).
func (s *Service) GetEffectiveMaintenanceWindow(ctx context.Context, tenantID, groupID uuid.UUID) (MaintenanceWindow, error) {
	var mw MaintenanceWindow
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		mw, err = effectiveMaintenanceWindowTx(ctx, tx, tenantID, groupID)
		return err
	})
	return mw, err
}

// effectiveMaintenanceWindowTx is GetEffectiveMaintenanceWindow inside the
// caller's transaction (see effectiveDownloadCapTx for why ticketFor needs it).
func effectiveMaintenanceWindowTx(ctx context.Context, tx pgx.Tx, tenantID, groupID uuid.UUID) (MaintenanceWindow, error) {
	var mw MaintenanceWindow
	err := func() error {
		var gid *uuid.UUID
		var daysJSON []byte
		err := tx.QueryRow(ctx, `
			select id, tenant_id, group_id, name, days, window_start, window_end,
				timezone, restart_allowed, created_by, created_at, updated_at
			from patch_maintenance_windows
			where tenant_id = $1 and group_id = $2
			order by created_at limit 1`, tenantID, groupID).Scan(
			&mw.ID, &mw.TenantID, &gid, &mw.Name, &daysJSON,
			&mw.WindowStart, &mw.WindowEnd, &mw.Timezone, &mw.RestartAllowed,
			&mw.CreatedBy, &mw.CreatedAt, &mw.UpdatedAt)
		if err == nil {
			if gid != nil {
				mw.GroupID = gid
			}
			_ = json.Unmarshal(daysJSON, &mw.Days)
			if mw.Days == nil {
				mw.Days = []string{}
			}
			return nil
		}
		if !noRows(err) {
			return err
		}
		// Fleet default.
		err = tx.QueryRow(ctx, `
			select id, tenant_id, group_id, name, days, window_start, window_end,
				timezone, restart_allowed, created_by, created_at, updated_at
			from patch_maintenance_windows
			where tenant_id = $1 and group_id is null
			order by created_at limit 1`, tenantID).Scan(
			&mw.ID, &mw.TenantID, &gid, &mw.Name, &daysJSON,
			&mw.WindowStart, &mw.WindowEnd, &mw.Timezone, &mw.RestartAllowed,
			&mw.CreatedBy, &mw.CreatedAt, &mw.UpdatedAt)
		if err == nil {
			if gid != nil {
				mw.GroupID = gid
			}
			_ = json.Unmarshal(daysJSON, &mw.Days)
			if mw.Days == nil {
				mw.Days = []string{}
			}
			return nil
		}
		if noRows(err) {
			return nil
		}
		return err
	}()
	if err != nil {
		return MaintenanceWindow{}, err
	}
	if mw.ID == uuid.Nil {
		return MaintenanceWindow{}, nil
	}
	return mw, nil
}
