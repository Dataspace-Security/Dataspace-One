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

// Blackouts and holiday calendars (PRD 10.3).
//
// A maintenance window says when installs may run; a blackout says when they
// must not, whatever the window says: a change freeze at quarter end, a
// public holiday when nobody is in to pick up a broken machine. They are
// kept for the whole workspace or one device group, each in its own time
// zone, and come in three shapes:
//
//   - one-off: from one local date and time to another;
//   - yearly: the same local month, day and time every year (a holiday);
//   - weekly: listed days between two local times (no installs on Friday
//     afternoons).
//
// A holiday is a blackout whose kind is "holiday", grouped into a named
// calendar so one country's list can be read and kept together.
//
// Two places enforce it. The dispatcher leaves a target pending while its
// device is inside a blackout, so no new install is sent. And the live
// install check every agent makes just before it runs an installer
// (InstallAllowed) refuses inside a blackout, so a package staged before the
// freeze does not install during it, whatever agent version holds it. An
// emergency deployment waits too, unless the blackout itself allows
// emergencies.

// Blackout is one period with no installs.
type Blackout struct {
	ID             uuid.UUID  `json:"id"`
	GroupID        *uuid.UUID `json:"group_id,omitempty"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	Calendar       string     `json:"calendar"`
	Timezone       string     `json:"timezone"`
	Recurrence     string     `json:"recurrence"`
	StartsLocal    string     `json:"starts_local,omitempty"`
	EndsLocal      string     `json:"ends_local,omitempty"`
	Days           []string   `json:"days"`
	DayStart       string     `json:"day_start,omitempty"`
	DayEnd         string     `json:"day_end,omitempty"`
	AllowEmergency bool       `json:"allow_emergency"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	// ActiveNow is filled on reads: the blackout is in force right now.
	ActiveNow bool `json:"active_now"`
}

// localStamp is the wire and storage form of a local date-time.
const localStamp = "2006-01-02T15:04"

const (
	RecurNone   = "none"
	RecurYearly = "yearly"
	RecurWeekly = "weekly"
)

// normalize trims, defaults and checks a blackout as an operator wrote it.
func (b *Blackout) normalize() error {
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 120 {
		return errf(ErrInvalid, "a name (1-120 characters) is required")
	}
	if b.Kind == "" {
		b.Kind = "blackout"
	}
	if b.Kind != "blackout" && b.Kind != "holiday" {
		return errf(ErrInvalid, "kind must be blackout or holiday")
	}
	b.Calendar = strings.TrimSpace(b.Calendar)
	if len(b.Calendar) > 120 {
		return errf(ErrInvalid, "a calendar name is at most 120 characters")
	}
	b.Timezone = zoneOrUTC(strings.TrimSpace(b.Timezone))
	if _, err := time.LoadLocation(b.Timezone); err != nil {
		return errf(ErrInvalid, "unknown timezone %q", b.Timezone)
	}
	if b.Recurrence == "" {
		b.Recurrence = RecurNone
	}
	switch b.Recurrence {
	case RecurNone, RecurYearly:
		start, err1 := time.Parse(localStamp, b.StartsLocal)
		end, err2 := time.Parse(localStamp, b.EndsLocal)
		if err1 != nil || err2 != nil {
			return errf(ErrInvalid, "starts_local and ends_local must be local date-times like 2026-12-24T00:00")
		}
		if b.Recurrence == RecurNone && !end.After(start) {
			return errf(ErrInvalid, "a blackout must end after it starts")
		}
		if b.Recurrence == RecurYearly {
			// The year is ignored; the span may cross New Year but not
			// last a whole year.
			if start.Month() == end.Month() && start.Day() == end.Day() && !end.After(start) && end.Format("15:04") == start.Format("15:04") {
				return errf(ErrInvalid, "a yearly blackout must not start and end at the same moment")
			}
		}
		b.Days, b.DayStart, b.DayEnd = []string{}, "", ""
	case RecurWeekly:
		if len(b.Days) == 0 {
			return errf(ErrInvalid, "a weekly blackout needs at least one day")
		}
		days := []string{}
		for _, d := range b.Days {
			d = strings.ToLower(strings.TrimSpace(d))
			if !dayListed([]string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, d) {
				return errf(ErrInvalid, "invalid day %q; use mon-sun", d)
			}
			if !dayListed(days, d) {
				days = append(days, d)
			}
		}
		b.Days = days
		if !hhmm.MatchString(b.DayStart) || !hhmm.MatchString(b.DayEnd) || b.DayStart == b.DayEnd {
			return errf(ErrInvalid, "day_start and day_end must be different HH:MM times")
		}
		b.StartsLocal, b.EndsLocal = "", ""
	default:
		return errf(ErrInvalid, "recurrence must be none, yearly or weekly")
	}
	if b.Days == nil {
		b.Days = []string{}
	}
	return nil
}

// Active reports whether now falls inside the blackout, on its own calendar.
// A blackout whose zone cannot be loaded is treated as active: guessing UTC
// could start an install inside a freeze, and holding back is the safe way
// to be wrong.
func (b Blackout) Active(now time.Time) bool {
	loc, err := time.LoadLocation(zoneOrUTC(b.Timezone))
	if err != nil {
		return true
	}
	local := now.In(loc)
	switch b.Recurrence {
	case RecurNone:
		start, e1 := time.ParseInLocation(localStamp, b.StartsLocal, loc)
		end, e2 := time.ParseInLocation(localStamp, b.EndsLocal, loc)
		if e1 != nil || e2 != nil {
			return true
		}
		return !local.Before(start) && local.Before(end)
	case RecurYearly:
		s, e1 := time.Parse(localStamp, b.StartsLocal)
		e, e2 := time.Parse(localStamp, b.EndsLocal)
		if e1 != nil || e2 != nil {
			return true
		}
		// Try the occurrence that started last year (one that crosses New
		// Year) and the one that starts this year.
		for _, y := range []int{local.Year() - 1, local.Year()} {
			start := time.Date(y, s.Month(), s.Day(), s.Hour(), s.Minute(), 0, 0, loc)
			end := time.Date(y, e.Month(), e.Day(), e.Hour(), e.Minute(), 0, 0, loc)
			if !end.After(start) {
				end = end.AddDate(1, 0, 0)
			}
			if !local.Before(start) && local.Before(end) {
				return true
			}
		}
		return false
	case RecurWeekly:
		return MaintenanceWindow{ID: b.ID, Days: b.Days, WindowStart: b.DayStart, WindowEnd: b.DayEnd, Timezone: b.Timezone}.InWindow(now)
	}
	return true
}

// holds reports whether the blackout stops an install of this deployment.
func (b Blackout) holds(now time.Time, emergency bool) bool {
	if emergency && b.AllowEmergency {
		return false
	}
	return b.Active(now)
}

const blackoutCols = `id, group_id, name, kind, calendar, timezone, recurrence, starts_local, ends_local,
	days, day_start, day_end, allow_emergency, created_by, created_at, updated_at`

func scanBlackout(sc interface{ Scan(...any) error }) (Blackout, error) {
	var b Blackout
	var days []byte
	err := sc.Scan(&b.ID, &b.GroupID, &b.Name, &b.Kind, &b.Calendar, &b.Timezone, &b.Recurrence,
		&b.StartsLocal, &b.EndsLocal, &days, &b.DayStart, &b.DayEnd, &b.AllowEmergency,
		&b.CreatedBy, &b.CreatedAt, &b.UpdatedAt)
	if err != nil {
		return b, err
	}
	_ = json.Unmarshal(days, &b.Days)
	if b.Days == nil {
		b.Days = []string{}
	}
	return b, nil
}

// ListBlackouts returns the workspace's blackouts and holidays, each marked
// with whether it is in force now.
func (s *Service) ListBlackouts(ctx context.Context, tenantID uuid.UUID) ([]Blackout, error) {
	out := []Blackout{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+blackoutCols+` from patch_blackouts
			order by kind, calendar, (group_id is not null), created_at, id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		now := s.now()
		for rows.Next() {
			b, err := scanBlackout(rows)
			if err != nil {
				return err
			}
			b.ActiveNow = b.Active(now)
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

func blackoutAudit(b Blackout) map[string]any {
	d := map[string]any{"name": b.Name, "kind": b.Kind, "calendar": b.Calendar, "timezone": b.Timezone,
		"recurrence": b.Recurrence, "allow_emergency": b.AllowEmergency}
	if b.GroupID != nil {
		d["group_id"] = b.GroupID.String()
	}
	if b.Recurrence == RecurWeekly {
		d["days"], d["span"] = b.Days, b.DayStart+"-"+b.DayEnd
	} else {
		d["starts"], d["ends"] = b.StartsLocal, b.EndsLocal
	}
	return d
}

// CreateBlackout adds a blackout or holiday.
func (s *Service) CreateBlackout(ctx context.Context, tenantID uuid.UUID, actor string, b Blackout) (Blackout, error) {
	if err := b.normalize(); err != nil {
		return Blackout{}, err
	}
	var out Blackout
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := store.NewID()
		if _, err := tx.Exec(ctx, `
			insert into patch_blackouts (id, tenant_id, group_id, name, kind, calendar, timezone, recurrence,
				starts_local, ends_local, days, day_start, day_end, allow_emergency, created_by, created_at, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$16)`,
			id, tenantID, b.GroupID, b.Name, b.Kind, b.Calendar, b.Timezone, b.Recurrence,
			b.StartsLocal, b.EndsLocal, mustJSON(b.Days), b.DayStart, b.DayEnd, b.AllowEmergency,
			strings.TrimPrefix(actor, "user:"), s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.blackout_created",
			ObjectType: "blackout", ObjectID: id.String(), Details: blackoutAudit(b)}); err != nil {
			return err
		}
		var err error
		out, err = scanBlackout(tx.QueryRow(ctx, `select `+blackoutCols+` from patch_blackouts where id = $1`, id))
		out.ActiveNow = out.Active(s.now())
		return err
	})
	return out, err
}

// UpdateBlackout replaces a blackout's settings.
func (s *Service) UpdateBlackout(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID, b Blackout) (Blackout, error) {
	if err := b.normalize(); err != nil {
		return Blackout{}, err
	}
	var out Blackout
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update patch_blackouts set group_id = $2, name = $3, kind = $4, calendar = $5, timezone = $6,
				recurrence = $7, starts_local = $8, ends_local = $9, days = $10, day_start = $11, day_end = $12,
				allow_emergency = $13, updated_at = $14
			where id = $1`, id, b.GroupID, b.Name, b.Kind, b.Calendar, b.Timezone, b.Recurrence,
			b.StartsLocal, b.EndsLocal, mustJSON(b.Days), b.DayStart, b.DayEnd, b.AllowEmergency, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(ErrNotFound, "blackout %s", id)
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.blackout_updated",
			ObjectType: "blackout", ObjectID: id.String(), Details: blackoutAudit(b)}); err != nil {
			return err
		}
		out, err = scanBlackout(tx.QueryRow(ctx, `select `+blackoutCols+` from patch_blackouts where id = $1`, id))
		out.ActiveNow = out.Active(s.now())
		return err
	})
	return out, err
}

// DeleteBlackout removes one.
func (s *Service) DeleteBlackout(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		b, err := scanBlackout(tx.QueryRow(ctx, `select `+blackoutCols+` from patch_blackouts where id = $1 for update`, id))
		if noRows(err) {
			return errf(ErrNotFound, "blackout %s", id)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from patch_blackouts where id = $1`, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.blackout_deleted",
			ObjectType: "blackout", ObjectID: id.String(), Details: blackoutAudit(b)})
	})
}

// blackoutHoldTx returns the first blackout that holds an install for a
// device in groupID (uuid.Nil: no group) now, or false.
func blackoutHoldTx(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, now time.Time, emergency bool) (Blackout, bool, error) {
	rows, err := tx.Query(ctx, `select `+blackoutCols+` from patch_blackouts
		where group_id is null or group_id = $1 order by created_at, id`, groupID)
	if err != nil {
		return Blackout{}, false, err
	}
	defer rows.Close()
	for rows.Next() {
		b, err := scanBlackout(rows)
		if err != nil {
			return Blackout{}, false, err
		}
		if b.holds(now, emergency) {
			return b, true, nil
		}
	}
	return Blackout{}, false, rows.Err()
}

// deviceGroupTx is the device's group, uuid.Nil when it has none.
func deviceGroupTx(ctx context.Context, tx pgx.Tx, deviceID string) (uuid.UUID, error) {
	var raw string
	err := tx.QueryRow(ctx, `select coalesce(device_group_id::text, '00000000-0000-0000-0000-000000000000')
		from devices where id::text = $1`, deviceID).Scan(&raw)
	if noRows(err) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, err
	}
	return uuid.Parse(raw)
}
