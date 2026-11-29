package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Agent security detail (gaps-p8, GC5; 0216): device certificate expiry, the
// rotation schedule, separate code and certificate rotation, and the standing
// "hold at pilot" mode for agent updates.

// Agent update modes.
const (
	AgentUpdateAutomatic   = "automatic"
	AgentUpdateHoldAtPilot = "hold_at_pilot"
)

// Rotation scopes. All is what rotation always was.
const (
	RotateAll          = "all"
	RotateCodes        = "codes"
	RotateCertificates = "certificates"
)

// ValidRotateScope reports whether s names a rotation scope ("" is all).
func ValidRotateScope(s string) bool {
	switch s {
	case "", RotateAll, RotateCodes, RotateCertificates:
		return true
	}
	return false
}

// ValidRotateEvery is the schedule's allowed intervals, in days.
func ValidRotateEvery(days int) bool {
	switch days {
	case 30, 90, 180, 365:
		return true
	}
	return false
}

// ErrAgentUpdateHeld refuses widening an agent update while the workspace
// holds updates at the pilot ring.
var ErrAgentUpdateHeld = errors.New("store: agent updates are held at the pilot ring")

// AgentSecurityPolicy is a tenant's standing choices.
type AgentSecurityPolicy struct {
	AutoRotate      bool       `json:"auto_rotate"`
	RotateEveryDays int        `json:"rotate_every_days"`
	AutoRotateSince *time.Time `json:"auto_rotate_since,omitempty"`
	UpdateMode      string     `json:"update_mode"`
	HeldAt          *time.Time `json:"held_at,omitempty"`
	HeldByEmail     string     `json:"held_by_email,omitempty"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
}

// DefaultAgentSecurityPolicy is what a tenant with no row has.
func DefaultAgentSecurityPolicy() AgentSecurityPolicy {
	return AgentSecurityPolicy{RotateEveryDays: 90, UpdateMode: AgentUpdateAutomatic}
}

func getAgentSecurityPolicyTx(ctx context.Context, tx pgx.Tx) (AgentSecurityPolicy, error) {
	p := DefaultAgentSecurityPolicy()
	var updated time.Time
	err := tx.QueryRow(ctx, `
		select a.auto_rotate, a.rotate_every_days, a.auto_rotate_since, a.update_mode,
		       a.held_at, coalesce(u.email, ''), a.updated_at
		from agent_security_policy a
		left join users u on u.tenant_id = a.tenant_id and u.id = a.held_by`).
		Scan(&p.AutoRotate, &p.RotateEveryDays, &p.AutoRotateSince, &p.UpdateMode,
			&p.HeldAt, &p.HeldByEmail, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return AgentSecurityPolicy{}, err
	}
	p.UpdatedAt = &updated
	return p, nil
}

// GetAgentSecurityPolicy reads a tenant's policy; no row reads as defaults.
func (db *DB) GetAgentSecurityPolicy(ctx context.Context, tenantID uuid.UUID) (AgentSecurityPolicy, error) {
	var out AgentSecurityPolicy
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = getAgentSecurityPolicyTx(ctx, tx)
		return err
	})
	if err != nil {
		return AgentSecurityPolicy{}, fmt.Errorf("store: agent security policy: %w", err)
	}
	return out, nil
}

// AgentSecurityPolicyChange is a partial update; nil fields are kept.
type AgentSecurityPolicyChange struct {
	AutoRotate      *bool
	RotateEveryDays *int
	UpdateMode      *string
}

// SetAgentSecurityPolicy applies a change and writes the audit row mkAudit
// builds (given the policy before and after) in the same transaction. It
// returns the policy before and after.
func (db *DB) SetAgentSecurityPolicy(ctx context.Context, tenantID uuid.UUID, ch AgentSecurityPolicyChange,
	by uuid.UUID, mkAudit func(before, after AgentSecurityPolicy) AuditEntry, now time.Time) (before, after AgentSecurityPolicy, err error) {
	if ch.RotateEveryDays != nil && !ValidRotateEvery(*ch.RotateEveryDays) {
		return before, after, fmt.Errorf("store: rotate_every_days must be 30, 90, 180 or 365")
	}
	if ch.UpdateMode != nil && *ch.UpdateMode != AgentUpdateAutomatic && *ch.UpdateMode != AgentUpdateHoldAtPilot {
		return before, after, fmt.Errorf("store: update_mode must be automatic or hold_at_pilot")
	}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if before, err = getAgentSecurityPolicyTx(ctx, tx); err != nil {
			return err
		}
		next := before
		if ch.AutoRotate != nil {
			if *ch.AutoRotate && !before.AutoRotate {
				t := now
				next.AutoRotateSince = &t
			}
			if !*ch.AutoRotate {
				next.AutoRotateSince = nil
			}
			next.AutoRotate = *ch.AutoRotate
		}
		if ch.RotateEveryDays != nil {
			next.RotateEveryDays = *ch.RotateEveryDays
		}
		var heldBy *uuid.UUID
		if ch.UpdateMode != nil && *ch.UpdateMode != before.UpdateMode {
			next.UpdateMode = *ch.UpdateMode
			if next.UpdateMode == AgentUpdateHoldAtPilot {
				t := now
				next.HeldAt, heldBy = &t, &by
			} else {
				next.HeldAt = nil
			}
		}
		if _, err := tx.Exec(ctx, `
			insert into agent_security_policy (tenant_id, auto_rotate, rotate_every_days,
			    auto_rotate_since, update_mode, held_at, held_by, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			on conflict (tenant_id) do update
			set auto_rotate = excluded.auto_rotate,
			    rotate_every_days = excluded.rotate_every_days,
			    auto_rotate_since = excluded.auto_rotate_since,
			    update_mode = excluded.update_mode,
			    held_at = excluded.held_at,
			    held_by = case when excluded.update_mode = 'hold_at_pilot'
			                   then coalesce(excluded.held_by, agent_security_policy.held_by) end,
			    updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, next.AutoRotate, next.RotateEveryDays, next.AutoRotateSince,
			next.UpdateMode, next.HeldAt, heldBy, by, now); err != nil {
			return err
		}
		if after, err = getAgentSecurityPolicyTx(ctx, tx); err != nil {
			return err
		}
		audit := mkAudit(before, after)
		audit.TenantID = tenantID
		_, err = db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if err != nil {
		return AgentSecurityPolicy{}, AgentSecurityPolicy{}, fmt.Errorf("store: set agent security policy: %w", err)
	}
	return before, after, nil
}

// agentUpdateHeldTx reports whether the tenant holds agent updates.
func agentUpdateHeldTx(ctx context.Context, tx pgx.Tx) (bool, error) {
	var mode string
	err := tx.QueryRow(ctx, `select update_mode from agent_security_policy`).Scan(&mode)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return mode == AgentUpdateHoldAtPilot, nil
}

// RotationClocks are the separate rotation times (0216).
type RotationClocks struct {
	SecretsRotatedAt *time.Time `json:"secrets_rotated_at,omitempty"`
	CertsRotatedAt   *time.Time `json:"certs_rotated_at,omitempty"`
	CodesRotatedAt   *time.Time `json:"codes_rotated_at,omitempty"`
}

// GetRotationClocks reads a tenant's rotation times.
func (db *DB) GetRotationClocks(ctx context.Context, tenantID uuid.UUID) (RotationClocks, error) {
	var c RotationClocks
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select secrets_rotated_at, certs_rotated_at, codes_rotated_at
			from agent_security_settings`).Scan(&c.SecretsRotatedAt, &c.CertsRotatedAt, &c.CodesRotatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return RotationClocks{}, fmt.Errorf("store: rotation clocks: %w", err)
	}
	return c, nil
}

// RotateAgentCertificatesTx marks every certificate issued before at for
// renewal on its device's next heartbeat, without touching uninstall codes.
// A tenant with no agent security row cannot rotate certificates alone: the
// row holds the uninstall key, so the first rotation must be a full one.
func RotateAgentCertificatesTx(ctx context.Context, tx pgx.Tx, at time.Time, by *uuid.UUID) (AgentSecurity, error) {
	tag, err := tx.Exec(ctx, `
		update agent_security_settings
		set certs_rotated_at = $1, rotated_by = $2, updated_by = $2, updated_at = now()`, at, by)
	if err != nil {
		return AgentSecurity{}, fmt.Errorf("store: rotate certificates: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return AgentSecurity{}, ErrAgentSecurityUnset
	}
	return getAgentSecurityTx(ctx, tx)
}

// RotateAgentCodesTx moves the uninstall-code generation on (a new key, the
// old one kept as previous) and bumps the signed settings version, without
// renewing certificates.
func RotateAgentCodesTx(ctx context.Context, tx pgx.Tx, sealedKey []byte, at time.Time, by *uuid.UUID) (AgentSecurity, error) {
	if _, err := tx.Exec(ctx, `
		insert into agent_security_settings (tenant_id, uninstall_key_sealed, codes_rotated_at, rotated_by, updated_by)
		values (app_current_tenant(), $1, $2, $3, $3)
		on conflict (tenant_id) do update
		set previous_key_sealed = agent_security_settings.uninstall_key_sealed,
		    uninstall_key_sealed = excluded.uninstall_key_sealed,
		    code_generation = agent_security_settings.code_generation + 1,
		    version = agent_security_settings.version + 1,
		    codes_rotated_at = excluded.codes_rotated_at,
		    rotated_by = excluded.rotated_by,
		    updated_by = excluded.updated_by, updated_at = now()`,
		sealedKey, at, by); err != nil {
		return AgentSecurity{}, fmt.Errorf("store: rotate codes: %w", err)
	}
	return getAgentSecurityTx(ctx, tx)
}

// DeviceCertSummary is the fleet's certificates, for Security controls.
type DeviceCertSummary struct {
	// Devices is every active device; WithCert those holding an unrevoked,
	// unexpired certificate.
	Devices  int `json:"devices"`
	WithCert int `json:"with_cert"`
	// Expired is active devices whose newest certificate has expired: they
	// cannot report until they re-enrol.
	Expired int `json:"expired"`
	// ExpiringIn7d is active devices whose newest certificate expires within
	// seven days.
	ExpiringIn7d int `json:"expiring_7d"`
	// SoonestExpiry is the earliest expiry among the active devices' newest
	// valid certificates, and the device holding it.
	SoonestExpiry         *time.Time `json:"soonest_expiry,omitempty"`
	SoonestExpiryDevice   string     `json:"soonest_expiry_device,omitempty"`
	SoonestExpiryDeviceID *uuid.UUID `json:"soonest_expiry_device_id,omitempty"`
	// NextRenewal is when the first device is due to renew its own
	// certificate: half-way through its validity, which the agent does by
	// itself (pki.ShouldRenew).
	NextRenewal *time.Time `json:"next_renewal,omitempty"`
	// LatestExpiry is the latest expiry among the active devices' newest
	// certificates.
	LatestExpiry *time.Time `json:"latest_expiry,omitempty"`
	// PendingRenewal counts active devices still on a certificate issued
	// before the last certificate rotation.
	PendingRenewal int `json:"pending_renewal"`
	// Stale lists up to five active devices whose newest certificate has
	// expired, oldest first: they need re-enrolling.
	Stale []StaleCertDevice `json:"stale"`
	// CAExpiry is the workspace CA's own expiry: no device certificate can
	// outlive it.
	CAExpiry *time.Time `json:"ca_expiry,omitempty"`
}

// StaleCertDevice is a device whose certificate has run out.
type StaleCertDevice struct {
	DeviceID  uuid.UUID  `json:"device_id"`
	Hostname  string     `json:"hostname"`
	ExpiredAt time.Time  `json:"expired_at"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

// DeviceCertSummaryFor reads the certificate picture from device_certificates.
func (db *DB) DeviceCertSummaryFor(ctx context.Context, tenantID uuid.UUID, now time.Time) (DeviceCertSummary, error) {
	var s DeviceCertSummary
	s.Stale = []StaleCertDevice{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var cutoff *time.Time
		if err := tx.QueryRow(ctx, `
			select coalesce(certs_rotated_at, secrets_rotated_at) from agent_security_settings`).
			Scan(&cutoff); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := tx.Query(ctx, `
			select d.id, coalesce(d.hostname, ''), d.last_seen_at,
			       c.not_before, c.not_after, c.issued_at
			from devices d
			left join lateral (
			    select not_before, not_after, issued_at from device_certificates c
			    where c.tenant_id = d.tenant_id and c.device_id = d.id and c.revoked_at is null
			    order by not_after desc limit 1
			) c on true
			where d.retired_at is null
			order by c.not_after nulls last`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id             uuid.UUID
				host           string
				seen           *time.Time
				nb, na, issued *time.Time
			)
			if err := rows.Scan(&id, &host, &seen, &nb, &na, &issued); err != nil {
				return err
			}
			s.Devices++
			if na == nil {
				continue
			}
			if !na.After(now) {
				s.Expired++
				if len(s.Stale) < 5 {
					s.Stale = append(s.Stale, StaleCertDevice{DeviceID: id, Hostname: host, ExpiredAt: *na, LastSeen: seen})
				}
				continue
			}
			s.WithCert++
			if na.Sub(now) <= 7*24*time.Hour {
				s.ExpiringIn7d++
			}
			if s.SoonestExpiry == nil || na.Before(*s.SoonestExpiry) {
				t, d := *na, id
				s.SoonestExpiry, s.SoonestExpiryDevice, s.SoonestExpiryDeviceID = &t, host, &d
			}
			if s.LatestExpiry == nil || na.After(*s.LatestExpiry) {
				t := *na
				s.LatestExpiry = &t
			}
			if nb != nil {
				half := nb.Add(na.Sub(*nb) / 2)
				if s.NextRenewal == nil || half.Before(*s.NextRenewal) {
					s.NextRenewal = &half
				}
			}
			if cutoff != nil && issued != nil && issued.Before(*cutoff) {
				s.PendingRenewal++
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return DeviceCertSummary{}, fmt.Errorf("store: device certificate summary: %w", err)
	}
	// The CA row holds the sealed signing key, so dlp_app cannot read the
	// table at all; its expiry is read as the system role, for this tenant
	// only.
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select max(not_after) from tenant_cas where tenant_id = $1`, tenantID).Scan(&s.CAExpiry)
	})
	if err != nil {
		return DeviceCertSummary{}, fmt.Errorf("store: workspace CA expiry: %w", err)
	}
	return s, nil
}

// AutoRotateDue is one tenant whose rotation schedule has come due.
type AutoRotateDue struct {
	TenantID uuid.UUID
	DueAt    time.Time
}

// AutoRotationsDue lists tenants with the schedule on whose last rotation
// (or the moment the schedule was switched on, if later) is at least the
// interval old. Read across tenants by the sweep.
func (db *DB) AutoRotationsDue(ctx context.Context, now time.Time) ([]AutoRotateDue, error) {
	var out []AutoRotateDue
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select p.tenant_id, `+autoRotateDueExpr+`
			from agent_security_policy p
			left join agent_security_settings s on s.tenant_id = p.tenant_id
			where p.auto_rotate and p.auto_rotate_since is not null`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d AutoRotateDue
			if err := rows.Scan(&d.TenantID, &d.DueAt); err != nil {
				return err
			}
			if !d.DueAt.After(now) {
				out = append(out, d)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: auto rotations due: %w", err)
	}
	return out, nil
}

// autoRotateDueExpr is when a workspace's schedule next rotates.
const autoRotateDueExpr = `greatest(coalesce(s.secrets_rotated_at, p.auto_rotate_since), p.auto_rotate_since)
	+ make_interval(days => p.rotate_every_days)`

// ClaimAutoRotationTx re-checks, inside the transaction that will rotate,
// that the workspace's scheduled rotation is still due, holding the
// schedule row locked until that transaction ends. AutoRotationsDue reads
// outside any lock, so two replicas (each runs a pass at start) can both see
// a rotation due; the second to get here waits for the first to commit and
// then finds it no longer due, so one cycle never rotates twice -- which
// would overwrite previous_key_sealed with the first rotation's key and lose
// the uninstall code every offline device still holds. due is false with no
// error when the schedule is off, gone, or not due.
//
// The lock is taken by its own statement first: a statement reading the
// settings row as well would, after waiting, re-check only the locked row
// and keep the settings row it read before the wait.
func ClaimAutoRotationTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, now time.Time) (time.Time, bool, error) {
	var one int
	err := tx.QueryRow(ctx, `select 1 from agent_security_policy where tenant_id = $1 for update`, tenantID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("store: lock rotation schedule: %w", err)
	}
	var dueAt time.Time
	err = tx.QueryRow(ctx, `
		select `+autoRotateDueExpr+`
		from agent_security_policy p
		left join agent_security_settings s on s.tenant_id = p.tenant_id
		where p.tenant_id = $1 and p.auto_rotate and p.auto_rotate_since is not null`, tenantID).Scan(&dueAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("store: rotation schedule: %w", err)
	}
	return dueAt, !dueAt.After(now), nil
}

// NextAutoRotation is when the schedule next rotates, or nil when it is off.
func NextAutoRotation(p AgentSecurityPolicy, lastRotated *time.Time) *time.Time {
	if !p.AutoRotate || p.AutoRotateSince == nil {
		return nil
	}
	base := *p.AutoRotateSince
	if lastRotated != nil && lastRotated.After(base) {
		base = *lastRotated
	}
	t := base.AddDate(0, 0, p.RotateEveryDays)
	return &t
}
