package patch

import (
	"context"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The tenant's reboot policy, and deferrals of whole patches.
//
// A reboot policy says what a device does once an update is installed and
// waiting for a restart:
//
//   - never: it does not restart on its own; the device page shows the
//     restart as pending until someone restarts it;
//   - window: it restarts inside the maintenance window, after a countdown;
//   - deferrable: the user is asked, and may put it off up to MaxDeferrals
//     times and for at most MaxDeferHours from when the restart became
//     pending; after that it is forced, in the maintenance window when there
//     is one, after a countdown.
//
// The policy travels to devices on every patch sync (PatchSyncResponse); the
// decision itself is the agent's (internal/agent/patch/reboot.go), so a device
// that cannot reach the server still keeps to the last policy it had. A
// deployment whose own reboot rule is "never" is never restarted by this.

// RebootSettings is the tenant setting.
type RebootSettings struct {
	// Configured is false when the tenant never saved one: devices then follow
	// each deployment's own reboot rule.
	Configured       bool       `json:"configured"`
	Mode             string     `json:"mode"`
	MaxDeferrals     int        `json:"max_deferrals"`
	MaxDeferHours    int        `json:"max_defer_hours"`
	DeferStepMinutes int        `json:"defer_step_minutes"`
	WindowStart      string     `json:"window_start"`
	WindowEnd        string     `json:"window_end"`
	CountdownMinutes int        `json:"countdown_minutes"`
	UpdatedBy        string     `json:"updated_by,omitempty"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
}

// DefaultRebootSettings is what an unconfigured tenant reads.
func DefaultRebootSettings() RebootSettings {
	return RebootSettings{Mode: protocol.RebootModeDeferrable, MaxDeferrals: 3, MaxDeferHours: 48,
		DeferStepMinutes: 60, CountdownMinutes: 10}
}

func (r *RebootSettings) validate() error {
	var errs []string
	switch r.Mode {
	case protocol.RebootModeNever, protocol.RebootModeWindow, protocol.RebootModeDeferrable:
	default:
		errs = append(errs, "mode must be never, window or deferrable")
	}
	if r.MaxDeferrals < 0 || r.MaxDeferrals > 20 {
		errs = append(errs, "max_deferrals must be 0-20")
	}
	if r.MaxDeferHours < 0 || r.MaxDeferHours > 720 {
		errs = append(errs, "max_defer_hours must be 0-720")
	}
	if r.DeferStepMinutes == 0 {
		r.DeferStepMinutes = 60
	}
	if r.DeferStepMinutes < 5 || r.DeferStepMinutes > 1440 {
		errs = append(errs, "defer_step_minutes must be 5-1440")
	}
	if r.CountdownMinutes == 0 {
		r.CountdownMinutes = 10
	}
	if r.CountdownMinutes < 1 || r.CountdownMinutes > 120 {
		errs = append(errs, "countdown_minutes must be 1-120")
	}
	if (r.WindowStart == "") != (r.WindowEnd == "") {
		errs = append(errs, "window_start and window_end must both be set or both empty")
	} else if r.WindowStart != "" && (!hhmm.MatchString(r.WindowStart) || !hhmm.MatchString(r.WindowEnd)) {
		errs = append(errs, "window times must be HH:MM (UTC)")
	}
	if r.Mode == protocol.RebootModeWindow && r.WindowStart == "" {
		errs = append(errs, "a window reboot policy needs a window")
	}
	if r.Mode == protocol.RebootModeDeferrable && r.MaxDeferrals == 0 && r.MaxDeferHours == 0 {
		errs = append(errs, "a deferrable policy needs a limit: max_deferrals or max_defer_hours")
	}
	if len(errs) > 0 {
		return errf(ErrInvalid, "%s", strings.Join(errs, "; "))
	}
	return nil
}

func rebootSettingsTx(ctx context.Context, tx pgx.Tx) (RebootSettings, error) {
	r := DefaultRebootSettings()
	var at time.Time
	err := tx.QueryRow(ctx, `
		select reboot_mode, max_deferrals, max_defer_hours, defer_step_minutes, window_start, window_end,
		       countdown_minutes, updated_by, updated_at
		from patch_settings`).Scan(&r.Mode, &r.MaxDeferrals, &r.MaxDeferHours, &r.DeferStepMinutes,
		&r.WindowStart, &r.WindowEnd, &r.CountdownMinutes, &r.UpdatedBy, &at)
	if noRows(err) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.Configured, r.UpdatedAt = true, &at
	return r, nil
}

// RebootSettings returns the tenant's reboot policy.
func (s *Service) RebootSettings(ctx context.Context, tenantID uuid.UUID) (RebootSettings, error) {
	var out RebootSettings
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = rebootSettingsTx(ctx, tx)
		return err
	})
	return out, err
}

// SetRebootSettings stores the tenant's reboot policy. Devices pick it up on
// their next patch sync.
func (s *Service) SetRebootSettings(ctx context.Context, tenantID uuid.UUID, actor string, r RebootSettings) (RebootSettings, error) {
	if err := r.validate(); err != nil {
		return RebootSettings{}, err
	}
	var out RebootSettings
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		before, err := rebootSettingsTx(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_settings (tenant_id, reboot_mode, max_deferrals, max_defer_hours, defer_step_minutes,
				window_start, window_end, countdown_minutes, updated_by, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			on conflict (tenant_id) do update set reboot_mode = excluded.reboot_mode,
				max_deferrals = excluded.max_deferrals, max_defer_hours = excluded.max_defer_hours,
				defer_step_minutes = excluded.defer_step_minutes, window_start = excluded.window_start,
				window_end = excluded.window_end, countdown_minutes = excluded.countdown_minutes,
				updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, r.Mode, r.MaxDeferrals, r.MaxDeferHours, r.DeferStepMinutes, r.WindowStart, r.WindowEnd,
			r.CountdownMinutes, strings.TrimPrefix(actor, "user:"), s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.reboot_policy_changed", ObjectType: "patch_settings", ObjectID: tenantID.String(),
			Details: map[string]any{"mode": r.Mode, "max_deferrals": r.MaxDeferrals, "max_defer_hours": r.MaxDeferHours,
				"defer_step_minutes": r.DeferStepMinutes, "window": r.WindowStart + "-" + r.WindowEnd,
				"countdown_minutes": r.CountdownMinutes, "previous_mode": before.Mode, "previously_configured": before.Configured}}); err != nil {
			return err
		}
		out, err = rebootSettingsTx(ctx, tx)
		return err
	})
	return out, err
}

// wire is the policy as it travels to a device.
func (r RebootSettings) wire() *protocol.PatchRebootPolicy {
	if !r.Configured {
		return nil
	}
	return &protocol.PatchRebootPolicy{
		Mode: r.Mode, MaxDeferrals: r.MaxDeferrals, MaxDeferHours: r.MaxDeferHours,
		DeferStepMinutes: r.DeferStepMinutes, WindowStart: r.WindowStart, WindowEnd: r.WindowEnd,
		CountdownMinutes: r.CountdownMinutes,
	}
}

// --- deferring a whole patch ----------------------------------------------

// Deferral is "not this patch before Until".
type Deferral struct {
	PackageID  string    `json:"package_id"`
	Until      time.Time `json:"until"`
	Reason     string    `json:"reason"`
	DeferredBy string    `json:"deferred_by"`
	DeferredAt time.Time `json:"deferred_at"`
}

// MaxPackageDeferral is the longest a patch may be put off in one go.
const MaxPackageDeferral = 90 * 24 * time.Hour

// DeferPackage puts a patch off until a date: auto-approve rules skip it and
// the Patches page lists it as deferred. It still counts against compliance
// while devices miss it: putting a patch off is a decision, not a fix. A zero
// until clears the deferral.
func (s *Service) DeferPackage(ctx context.Context, tenantID uuid.UUID, actor, id string, until time.Time, reason string) (*Deferral, error) {
	now := s.now()
	clear := until.IsZero()
	if !clear {
		if err := requireReason(reason); err != nil {
			return nil, err
		}
		if !until.After(now) {
			return nil, errf(ErrInvalid, "defer until a time in the future")
		}
		if until.Sub(now) > MaxPackageDeferral {
			return nil, errf(ErrInvalid, "a patch can be deferred for at most 90 days at a time")
		}
	}
	var out *Deferral
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := getPackage(ctx, tx, id)
		if err != nil {
			return err
		}
		if clear {
			if _, err := tx.Exec(ctx, `delete from patch_package_deferrals where package_id = $1`, id); err != nil {
				return err
			}
			return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.deferral_cleared", ObjectType: "package", ObjectID: id, PackageID: id,
				Details: map[string]any{"reason": reason}})
		}
		if p.State != "quarantined" && p.State != "approved" {
			return errf(ErrConflict, "package is %s; only a patch waiting for approval or approved can be deferred", p.State)
		}
		by := strings.TrimPrefix(actor, "user:")
		if _, err := tx.Exec(ctx, `
			insert into patch_package_deferrals (tenant_id, package_id, until, reason, deferred_by, deferred_at)
			values ($1,$2,$3,$4,$5,$6)
			on conflict (tenant_id, package_id) do update set until = excluded.until, reason = excluded.reason,
				deferred_by = excluded.deferred_by, deferred_at = excluded.deferred_at`,
			tenantID, id, until.UTC(), truncate(reason, 500), by, now); err != nil {
			return err
		}
		out = &Deferral{PackageID: id, Until: until.UTC(), Reason: reason, DeferredBy: by, DeferredAt: now}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.deferred", ObjectType: "package", ObjectID: id, PackageID: id,
			Details: map[string]any{"until": until.UTC().Format(time.RFC3339), "reason": reason, "severity": p.Severity}})
	})
	return out, err
}

// activeDeferrals returns the deferrals that have not run out, by package.
func activeDeferrals(ctx context.Context, tx pgx.Tx, now time.Time) (map[string]Deferral, error) {
	rows, err := tx.Query(ctx, `
		select package_id, until, reason, deferred_by, deferred_at from patch_package_deferrals where until > $1`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Deferral{}
	for rows.Next() {
		var d Deferral
		if err := rows.Scan(&d.PackageID, &d.Until, &d.Reason, &d.DeferredBy, &d.DeferredAt); err != nil {
			return nil, err
		}
		out[d.PackageID] = d
	}
	return out, rows.Err()
}
