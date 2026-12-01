package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RolloutWindow is when a tenant's rollouts may widen on their own (0095).
type RolloutWindow struct {
	Enabled     bool   `json:"enabled"`
	StartMinute int    `json:"start_minute"`
	EndMinute   int    `json:"end_minute"`
	Days        int    `json:"days"`
	Timezone    string `json:"timezone"`
	// FreezeUntil stops automatic promotion entirely until then.
	FreezeUntil  *time.Time `json:"freeze_until,omitempty"`
	FreezeReason string     `json:"freeze_reason,omitempty"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

// DefaultRolloutWindow is what an unconfigured tenant reads: no window, and
// the shape a console form starts from when someone turns one on.
func DefaultRolloutWindow() RolloutWindow {
	return RolloutWindow{StartMinute: 600, EndMinute: 960, Days: 0b0011111, Timezone: "UTC"}
}

// Validate is the invariant a stored window must keep.
func (w RolloutWindow) Validate() error {
	if w.StartMinute < 0 || w.StartMinute > 1439 || w.EndMinute < 1 || w.EndMinute > 1440 || w.StartMinute >= w.EndMinute {
		return errors.New("the window must start before it ends, within one day")
	}
	if w.Days < 1 || w.Days > 127 {
		return errors.New("the window needs at least one day")
	}
	if _, err := time.LoadLocation(w.Timezone); err != nil {
		return fmt.Errorf("unknown timezone %q", w.Timezone)
	}
	if len(w.FreezeReason) > 500 {
		return errors.New("the freeze reason is too long")
	}
	return nil
}

// GetRolloutWindow reads the tenant's window, or the default (disabled)
// when none was ever set.
func (db *DB) GetRolloutWindow(ctx context.Context, tenantID uuid.UUID) (RolloutWindow, error) {
	var w RolloutWindow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		w, err = RolloutWindowTx(ctx, tx)
		return err
	})
	if err != nil {
		return RolloutWindow{}, fmt.Errorf("store: rollout window: %w", err)
	}
	return w, nil
}

// GetRolloutWindowTx is the read inside a transaction the caller holds: an
// agent update promoted under that transaction judges its window under the
// same one.
func (db *DB) GetRolloutWindowTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (RolloutWindow, error) {
	w, err := RolloutWindowTx(ctx, tx)
	if err != nil {
		return RolloutWindow{}, fmt.Errorf("store: rollout window: %w", err)
	}
	return w, nil
}

// RolloutWindowTx reads the window inside a tenant transaction the caller
// holds (the patch promoter judges a ring in the same transaction that widens
// it).
func RolloutWindowTx(ctx context.Context, tx pgx.Tx) (RolloutWindow, error) {
	w := DefaultRolloutWindow()
	var reason *string
	var updated time.Time
	err := tx.QueryRow(ctx, `
		select enabled, start_minute, end_minute, days, timezone,
		       freeze_until, freeze_reason, updated_at
		from rollout_windows`).Scan(&w.Enabled, &w.StartMinute, &w.EndMinute,
		&w.Days, &w.Timezone, &w.FreezeUntil, &reason, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, nil
	}
	if err != nil {
		return RolloutWindow{}, err
	}
	if reason != nil {
		w.FreezeReason = *reason
	}
	w.UpdatedAt = &updated
	return w, nil
}

// SetRolloutWindow stores the tenant's window.
func (db *DB) SetRolloutWindow(ctx context.Context, tenantID uuid.UUID, w RolloutWindow, by *uuid.UUID) error {
	if err := w.Validate(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	var reason *string
	if w.FreezeReason != "" {
		reason = &w.FreezeReason
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into rollout_windows (tenant_id, enabled, start_minute, end_minute, days,
			                             timezone, freeze_until, freeze_reason, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
			on conflict (tenant_id) do update
			set enabled = excluded.enabled, start_minute = excluded.start_minute,
			    end_minute = excluded.end_minute, days = excluded.days,
			    timezone = excluded.timezone, freeze_until = excluded.freeze_until,
			    freeze_reason = excluded.freeze_reason, updated_by = excluded.updated_by,
			    updated_at = now()`,
			tenantID, w.Enabled, w.StartMinute, w.EndMinute, w.Days, w.Timezone,
			w.FreezeUntil, reason, by)
		return err
	})
}

// Allows reports whether automatic promotion may happen at t, and if not,
// why and when it next may. A frozen tenant waits for the freeze; outside
// the window, for the window's next opening.
func (w RolloutWindow) Allows(t time.Time) (ok bool, reason string, next time.Time) {
	if w.FreezeUntil != nil && t.Before(*w.FreezeUntil) {
		reason = "promotion is frozen"
		if w.FreezeReason != "" {
			reason += ": " + w.FreezeReason
		}
		next = *w.FreezeUntil
		if w.Enabled {
			if open, after := w.window(*w.FreezeUntil); !open {
				next = after
			}
		}
		return false, reason, next
	}
	if !w.Enabled {
		return true, "", time.Time{}
	}
	if open, after := w.window(t); !open {
		return false, "outside the promotion window", after
	}
	return true, "", time.Time{}
}

// window reports whether t is inside the weekly window and, if not, when it
// next opens.
func (w RolloutWindow) window(t time.Time) (open bool, next time.Time) {
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		loc = time.UTC
	}
	local := t.In(loc)
	inDay := func(d time.Time) bool { return w.Days&(1<<((int(d.Weekday())+6)%7)) != 0 }
	minute := local.Hour()*60 + local.Minute()
	if inDay(local) && minute >= w.StartMinute && minute < w.EndMinute {
		return true, time.Time{}
	}
	// The next opening: today if the window is still ahead, else the next
	// day in the mask. Eight days covers a mask with one day in it.
	midnight := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	for i := 0; i <= 7; i++ {
		day := midnight.AddDate(0, 0, i)
		if !inDay(day) {
			continue
		}
		opens := day.Add(time.Duration(w.StartMinute) * time.Minute)
		if opens.After(local) {
			return false, opens
		}
	}
	return false, time.Time{}
}
