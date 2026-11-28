package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Tamper protection, uninstall codes and the rotate-all switch (0097). The
// cryptography lives in internal/server/tamper and internal/uninstallcode;
// this file is rows.

// ChangeActionAgentSecretsRotate is rotating every agent secret in a tenant
// (0097): new uninstall codes everywhere and a certificate renewal on every
// device's next heartbeat.
const ChangeActionAgentSecretsRotate = "agent.secrets.rotate"

// ErrAgentSecurityUnset means the tenant has never configured Security
// controls, so there is no uninstall key to derive codes from.
var ErrAgentSecurityUnset = errors.New("store: agent security has not been configured")

// AgentSecurity is a tenant's tamper-protection state, without its keys.
type AgentSecurity struct {
	// Configured is false for a tenant with no row: protection off, no key.
	Configured       bool       `json:"configured"`
	TamperProtection bool       `json:"tamper_protection"`
	Version          int64      `json:"version"`
	CodeGeneration   int        `json:"code_generation"`
	SecretsRotatedAt *time.Time `json:"secrets_rotated_at,omitempty"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
	// CertsRotatedAt and CodesRotatedAt are the separate rotation clocks
	// (0216): a full rotation sets both, a certificate or code rotation one.
	CertsRotatedAt *time.Time `json:"certs_rotated_at,omitempty"`
	CodesRotatedAt *time.Time `json:"codes_rotated_at,omitempty"`
}

// CertCutoff is the time before which a device's certificate is renewed on
// its next heartbeat: the last certificate rotation, or (rows from before
// 0216 was applied in memory) the last full rotation.
func (s AgentSecurity) CertCutoff() *time.Time {
	if s.CertsRotatedAt != nil {
		return s.CertsRotatedAt
	}
	return s.SecretsRotatedAt
}

// AgentSecurityKeys are the sealed uninstall keys. Ciphertext only; the
// tamper service opens them.
type AgentSecurityKeys struct {
	Generation int
	Current    []byte
	// Previous is the key for Generation-1, or nil.
	Previous []byte
}

// GetAgentSecurity reads a tenant's settings; an unconfigured tenant reads
// as off.
func (db *DB) GetAgentSecurity(ctx context.Context, tenantID uuid.UUID) (AgentSecurity, error) {
	var out AgentSecurity
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = getAgentSecurityTx(ctx, tx)
		return err
	})
	if err != nil {
		return AgentSecurity{}, fmt.Errorf("store: agent security: %w", err)
	}
	return out, nil
}

func getAgentSecurityTx(ctx context.Context, tx pgx.Tx) (AgentSecurity, error) {
	var (
		s       AgentSecurity
		updated time.Time
	)
	err := tx.QueryRow(ctx, `
		select tamper_protection, version, code_generation, secrets_rotated_at, updated_at,
		       certs_rotated_at, codes_rotated_at
		from agent_security_settings`).Scan(&s.TamperProtection, &s.Version, &s.CodeGeneration,
		&s.SecretsRotatedAt, &updated, &s.CertsRotatedAt, &s.CodesRotatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentSecurity{}, nil
	}
	if err != nil {
		return AgentSecurity{}, err
	}
	s.Configured, s.UpdatedAt = true, &updated
	return s, nil
}

// AgentSecurityKeysFor returns the sealed uninstall keys, or
// ErrAgentSecurityUnset.
func (db *DB) AgentSecurityKeysFor(ctx context.Context, tenantID uuid.UUID) (AgentSecurityKeys, error) {
	var k AgentSecurityKeys
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select code_generation, uninstall_key_sealed, previous_key_sealed
			from agent_security_settings`).Scan(&k.Generation, &k.Current, &k.Previous)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentSecurityKeys{}, ErrAgentSecurityUnset
	}
	if err != nil {
		return AgentSecurityKeys{}, fmt.Errorf("store: agent security keys: %w", err)
	}
	return k, nil
}

// SetTamperProtection switches tamper protection for a tenant and bumps the
// settings version so every agent is sent a new signed document. sealedKey is
// used only if the tenant has no row yet: it becomes the first uninstall key.
//
// With no sealedKey (every switch after the first) the existing row is
// updated in place and its uninstall key is kept. It used to go through the
// same upsert, and Postgres checks a row's NOT NULL columns before it looks
// for a conflict: a nil key failed the insert half with a not-null violation
// on uninstall_key_sealed, so the second switch of protection returned 500.
// A nil key for a tenant with no row is ErrAgentSecurityUnset -- there is no
// key to keep.
func (db *DB) SetTamperProtection(ctx context.Context, tenantID uuid.UUID, on bool, sealedKey []byte, by *uuid.UUID) (AgentSecurity, error) {
	var out AgentSecurity
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if sealedKey == nil {
			tag, err := tx.Exec(ctx, `
				update agent_security_settings
				set tamper_protection = $2,
				    version = version + 1,
				    updated_by = $3, updated_at = now()
				where tenant_id = $1`,
				tenantID, on, by)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrAgentSecurityUnset
			}
		} else if _, err := tx.Exec(ctx, `
			insert into agent_security_settings (tenant_id, tamper_protection, uninstall_key_sealed, updated_by)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update
			set tamper_protection = excluded.tamper_protection,
			    version = agent_security_settings.version + 1,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, on, sealedKey, by); err != nil {
			return err
		}
		var err error
		out, err = getAgentSecurityTx(ctx, tx)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrAgentSecurityUnset) {
			return AgentSecurity{}, ErrAgentSecurityUnset
		}
		return AgentSecurity{}, fmt.Errorf("store: set tamper protection: %w", err)
	}
	return out, nil
}

// RotateAgentSecretsTx replaces the uninstall key, bumps the code generation
// and the settings version, and marks every certificate issued before now for
// renewal. Runs inside a transaction the caller holds -- the change-approval
// decision, or the direct path -- so the rotation and its audit row commit
// together. A tenant with no row gets one, with protection still off: rotating
// is meaningful before protection is ever switched on, for the certificates.
func RotateAgentSecretsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, sealedKey []byte, by *uuid.UUID, at time.Time) (AgentSecurity, error) {
	if _, err := tx.Exec(ctx, `
		insert into agent_security_settings (tenant_id, uninstall_key_sealed, secrets_rotated_at,
		    certs_rotated_at, codes_rotated_at, rotated_by, updated_by)
		values ($1, $2, $3, $3, $3, $4, $4)
		on conflict (tenant_id) do update
		set previous_key_sealed = agent_security_settings.uninstall_key_sealed,
		    uninstall_key_sealed = excluded.uninstall_key_sealed,
		    code_generation = agent_security_settings.code_generation + 1,
		    version = agent_security_settings.version + 1,
		    secrets_rotated_at = excluded.secrets_rotated_at,
		    certs_rotated_at = excluded.certs_rotated_at,
		    codes_rotated_at = excluded.codes_rotated_at,
		    rotated_by = excluded.rotated_by,
		    updated_by = excluded.updated_by, updated_at = now()`,
		tenantID, sealedKey, at, by); err != nil {
		return AgentSecurity{}, fmt.Errorf("store: rotate agent secrets: %w", err)
	}
	return getAgentSecurityTx(ctx, tx)
}

// DeviceAgentState is what a device last reported about its settings and its
// integrity.
type DeviceAgentState struct {
	SettingsSeq     int64      `json:"settings_seq"`
	CodeGeneration  int        `json:"code_generation"`
	TamperProtected bool       `json:"tamper_protected"`
	TamperDetected  bool       `json:"tamper_detected"`
	TamperReason    string     `json:"tamper_reason,omitempty"`
	TamperSince     *time.Time `json:"tamper_since,omitempty"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
}

// HeartbeatSecurity is what the heartbeat needs to answer a device: the
// tenant's settings, and when the certificate the device presented was issued.
type HeartbeatSecurity struct {
	AgentSecurity
	// CertIssuedAt is nil if the presented serial is not recorded, which the
	// mTLS check makes impossible for a live request.
	CertIssuedAt *time.Time
	// NewlyTampered is set when this heartbeat turned the device's tamper flag
	// on, or changed its reason while on: the moment to tell someone, rather
	// than on every beat while it stays on.
	NewlyTampered bool
	// Previous is the state before this heartbeat.
	Previous DeviceAgentState
}

// AgentHeartbeat reads the tenant's settings and the presented certificate's
// issue time, and records what the device reported -- one transaction, and a
// write only when something changed, because this runs on every heartbeat from
// every device.
func (db *DB) AgentHeartbeat(ctx context.Context, tenantID, deviceID uuid.UUID, certSerial string, reported DeviceAgentState, now time.Time) (HeartbeatSecurity, error) {
	var out HeartbeatSecurity
	if len(reported.TamperReason) > 500 {
		reported.TamperReason = reported.TamperReason[:500]
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if out.AgentSecurity, err = getAgentSecurityTx(ctx, tx); err != nil {
			return err
		}
		var issued time.Time
		err = tx.QueryRow(ctx, `
			select issued_at from device_certificates
			where device_id = $1 and serial_number = $2`, deviceID, certSerial).Scan(&issued)
		switch {
		case err == nil:
			out.CertIssuedAt = &issued
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}

		var (
			prev    DeviceAgentState
			reason  *string
			updated time.Time
			exists  = true
		)
		err = tx.QueryRow(ctx, `
			select settings_seq, code_generation, tamper_protected, tamper_detected,
			       tamper_reason, tamper_since, updated_at
			from device_agent_state where device_id = $1
			for update`, deviceID).Scan(&prev.SettingsSeq, &prev.CodeGeneration,
			&prev.TamperProtected, &prev.TamperDetected, &reason, &prev.TamperSince, &updated)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			exists = false
		case err != nil:
			return err
		default:
			if reason != nil {
				prev.TamperReason = *reason
			}
			prev.UpdatedAt = &updated
		}
		out.Previous = prev

		if reported.TamperDetected {
			out.NewlyTampered = !prev.TamperDetected || prev.TamperReason != reported.TamperReason
		}
		if exists && prev.SettingsSeq == reported.SettingsSeq && prev.CodeGeneration == reported.CodeGeneration &&
			prev.TamperProtected == reported.TamperProtected && prev.TamperDetected == reported.TamperDetected &&
			prev.TamperReason == reported.TamperReason {
			return nil
		}
		if !exists && reported == (DeviceAgentState{}) {
			// An older agent, or one with nothing to say: no row is the same
			// answer and costs no write.
			return nil
		}

		since := prev.TamperSince
		switch {
		case !reported.TamperDetected:
			since = nil
		case !prev.TamperDetected || since == nil:
			since = &now
		}
		var newReason *string
		if reported.TamperReason != "" {
			newReason = &reported.TamperReason
		}
		_, err = tx.Exec(ctx, `
			insert into device_agent_state (tenant_id, device_id, settings_seq, code_generation,
			    tamper_protected, tamper_detected, tamper_reason, tamper_since, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			on conflict (tenant_id, device_id) do update
			set settings_seq = excluded.settings_seq, code_generation = excluded.code_generation,
			    tamper_protected = excluded.tamper_protected, tamper_detected = excluded.tamper_detected,
			    tamper_reason = excluded.tamper_reason, tamper_since = excluded.tamper_since,
			    updated_at = excluded.updated_at`,
			tenantID, deviceID, reported.SettingsSeq, reported.CodeGeneration,
			reported.TamperProtected, reported.TamperDetected, newReason, since, now)
		return err
	})
	if err != nil {
		return HeartbeatSecurity{}, fmt.Errorf("store: agent heartbeat security: %w", err)
	}
	return out, nil
}

// DeviceAgentStateFor returns what a device last reported; ok is false when
// it never has.
func (db *DB) DeviceAgentStateFor(ctx context.Context, tenantID, deviceID uuid.UUID) (DeviceAgentState, bool, error) {
	var (
		st      DeviceAgentState
		reason  *string
		updated time.Time
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select settings_seq, code_generation, tamper_protected, tamper_detected,
			       tamper_reason, tamper_since, updated_at
			from device_agent_state where device_id = $1`, deviceID).Scan(&st.SettingsSeq,
			&st.CodeGeneration, &st.TamperProtected, &st.TamperDetected, &reason, &st.TamperSince, &updated)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DeviceAgentState{}, false, nil
	}
	if err != nil {
		return DeviceAgentState{}, false, fmt.Errorf("store: device agent state: %w", err)
	}
	if reason != nil {
		st.TamperReason = *reason
	}
	st.UpdatedAt = &updated
	return st, true, nil
}

// DeviceRetiredAt reports whether a device exists in the tenant and when it was
// retired (nil while active). ErrDeviceNotFound for an unknown device.
func (db *DB) DeviceRetiredAt(ctx context.Context, tenantID, deviceID uuid.UUID) (*time.Time, string, error) {
	var (
		retired  *time.Time
		hostname string
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select retired_at, hostname from devices where id = $1`, deviceID).
			Scan(&retired, &hostname)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrDeviceNotFound
	}
	if err != nil {
		return nil, "", fmt.Errorf("store: device: %w", err)
	}
	return retired, hostname, nil
}

// TamperReport is one tamper event a device filed.
type TamperReport struct {
	ID             uuid.UUID  `json:"id"`
	DeviceID       uuid.UUID  `json:"device_id"`
	Hostname       string     `json:"hostname"`
	Kind           string     `json:"kind"`
	Detail         string     `json:"detail,omitempty"`
	Generation     *int       `json:"generation,omitempty"`
	OccurredAt     time.Time  `json:"occurred_at"`
	ReceivedAt     time.Time  `json:"received_at"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
}

// uninstallAuthorized is protocol.TamperUninstallAuthorized, the report kind
// that sets a device's uninstall tombstone (devices.uninstalled_at, 0122).
const uninstallAuthorized = "uninstall_authorized"

// InsertTamperReport records one event. The kind check is the schema's. An
// uninstall_authorized report also sets the device's tombstone.
func (db *DB) InsertTamperReport(ctx context.Context, tenantID uuid.UUID, r TamperReport) (TamperReport, error) {
	r.ID = NewID()
	if len(r.Detail) > 500 {
		r.Detail = r.Detail[:500]
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			with ins as (
			    insert into device_tamper_reports (id, tenant_id, device_id, kind, detail, generation, occurred_at)
			    values ($1, $2, $3, $4, $5, $6, $7)
			    returning received_at, device_id
			)
			select ins.received_at, coalesce(d.hostname, '')
			from ins left join devices d on d.id = ins.device_id`,
			r.ID, tenantID, r.DeviceID, r.Kind, r.Detail, r.Generation, r.OccurredAt).Scan(&r.ReceivedAt, &r.Hostname); err != nil {
			return err
		}
		if r.Kind != uninstallAuthorized {
			return nil
		}
		// The tombstone (0122): the agent was removed with its code. Stamped
		// with the receipt time, which Heartbeat compares against.
		_, err := tx.Exec(ctx, `update devices set uninstalled_at = $2 where id = $1`, r.DeviceID, r.ReceivedAt)
		return err
	})
	if err != nil {
		return TamperReport{}, fmt.Errorf("store: insert tamper report: %w", err)
	}
	return r, nil
}

// ListTamperReports returns a tenant's reports, newest first: one device's
// when deviceID is set, only unacknowledged ones when openOnly.
func (db *DB) ListTamperReports(ctx context.Context, tenantID uuid.UUID, deviceID *uuid.UUID, openOnly bool, limit int) ([]TamperReport, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []TamperReport
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select r.id, r.device_id, coalesce(d.hostname, ''), r.kind, r.detail, r.generation,
			       r.occurred_at, r.received_at, r.acknowledged_at
			from device_tamper_reports r
			left join devices d on d.tenant_id = r.tenant_id and d.id = r.device_id
			where ($1::uuid is null or r.device_id = $1)
			  and (not $2 or r.acknowledged_at is null)
			order by r.received_at desc
			limit $3`, deviceID, openOnly, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r TamperReport
			if err := rows.Scan(&r.ID, &r.DeviceID, &r.Hostname, &r.Kind, &r.Detail, &r.Generation,
				&r.OccurredAt, &r.ReceivedAt, &r.AcknowledgedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list tamper reports: %w", err)
	}
	return out, nil
}

// AcknowledgeTamperReports marks a device's open reports as seen (every
// device's when deviceID is nil) and returns how many it marked.
func (db *DB) AcknowledgeTamperReports(ctx context.Context, tenantID uuid.UUID, deviceID *uuid.UUID, by uuid.UUID) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update device_tamper_reports set acknowledged_at = now(), acknowledged_by = $2
			where acknowledged_at is null and ($1::uuid is null or device_id = $1)`, deviceID, by)
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: acknowledge tamper reports: %w", err)
	}
	return n, nil
}

// TamperSummary is the fleet-wide count the console's "Needs you" strip
// shows: devices currently reporting tamper, and open reports that are not a
// legitimate, coded uninstall.
type TamperSummary struct {
	DevicesTampered int            `json:"devices_tampered"`
	OpenReports     int            `json:"open_reports"`
	Recent          []TamperReport `json:"recent"`
}

// TamperSummaryFor computes the summary for active devices.
func (db *DB) TamperSummaryFor(ctx context.Context, tenantID uuid.UUID) (TamperSummary, error) {
	var s TamperSummary
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select
			  (select count(*) from device_agent_state st
			     join devices d on d.tenant_id = st.tenant_id and d.id = st.device_id
			    where st.tamper_detected and d.retired_at is null),
			  (select count(*) from device_tamper_reports
			    where acknowledged_at is null and kind <> 'uninstall_authorized')`).
			Scan(&s.DevicesTampered, &s.OpenReports); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return TamperSummary{}, fmt.Errorf("store: tamper summary: %w", err)
	}
	recent, err := db.ListTamperReports(ctx, tenantID, nil, true, 5)
	if err != nil {
		return TamperSummary{}, err
	}
	s.Recent = recent
	return s, nil
}

// RotationProgress is how far the last rotate-all has reached the fleet.
type RotationProgress struct {
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	// Devices is every active (not retired) device.
	Devices int `json:"devices"`
	// Renewed is how many of them hold a certificate issued since the
	// rotation.
	Renewed int `json:"renewed"`
	// CodesCurrent is how many report the current uninstall-code generation.
	CodesCurrent int `json:"codes_current"`
	// SettingsCurrent is how many hold the current signed settings document.
	SettingsCurrent int `json:"settings_current"`
}

// AgentRotationProgressFor counts the fleet against the tenant's settings.
func (db *DB) AgentRotationProgressFor(ctx context.Context, tenantID uuid.UUID) (RotationProgress, error) {
	var p RotationProgress
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		s, err := getAgentSecurityTx(ctx, tx)
		if err != nil {
			return err
		}
		p.RotatedAt = s.SecretsRotatedAt
		cut := s.CertCutoff()
		return tx.QueryRow(ctx, `
			select count(*),
			       count(*) filter (where $1::timestamptz is not null and exists (
			           select 1 from device_certificates c
			           where c.tenant_id = d.tenant_id and c.device_id = d.id
			             and c.revoked_at is null and c.issued_at >= $1)),
			       count(*) filter (where st.code_generation = $2),
			       count(*) filter (where st.settings_seq = $3)
			from devices d
			left join device_agent_state st on st.tenant_id = d.tenant_id and st.device_id = d.id
			where d.retired_at is null`,
			cut, s.CodeGeneration, s.Version).Scan(&p.Devices, &p.Renewed, &p.CodesCurrent, &p.SettingsCurrent)
	})
	if err != nil {
		return RotationProgress{}, fmt.Errorf("store: rotation progress: %w", err)
	}
	return p, nil
}
