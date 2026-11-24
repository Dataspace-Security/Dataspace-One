package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Remote connect storage (0115). The state machine and every rule about who
// may do what live in internal/server/remote; this file is rows. The *Tx
// functions run inside a tenant transaction the caller holds, so a state
// change, the command that carries it to the device and its audit row
// commit together.

// ChangeActionRemoteUnattended is starting an unattended remote session on a
// server or kiosk. It always needs a second person; the tenant's approval
// setting for it is never consulted.
const ChangeActionRemoteUnattended = "remote.unattended"

// Errors.
var (
	ErrRemoteSessionNotFound = errors.New("store: remote session not found")
	// ErrRemoteSessionLive means the device already has a live session.
	ErrRemoteSessionLive = errors.New("store: the device already has a live remote session")
)

// RemoteSettings is the workspace's remote connect switch. The zero value
// is the default: everything off.
type RemoteSettings struct {
	Enabled                bool       `json:"enabled"`
	UnattendedEnabled      bool       `json:"unattended_enabled"`
	RecordingEnabled       bool       `json:"recording_enabled"`
	RecordingRetentionDays int        `json:"recording_retention_days"`
	UpdatedAt              *time.Time `json:"updated_at,omitempty"`
	UpdatedByEmail         string     `json:"updated_by_email,omitempty"`
}

// DefaultRemoteRecordingRetentionDays is the retention a workspace starts with.
const DefaultRemoteRecordingRetentionDays = 30

// RemoteSettingsFor returns the tenant's settings, or the defaults.
func (db *DB) RemoteSettingsFor(ctx context.Context, tenantID uuid.UUID) (RemoteSettings, error) {
	var s RemoteSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		s, err = RemoteSettingsTx(ctx, tx, tenantID)
		return err
	})
	if err != nil {
		return RemoteSettings{}, err
	}
	return s, nil
}

// RemoteSettingsTx reads the settings inside a transaction the caller holds.
func RemoteSettingsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (RemoteSettings, error) {
	s := RemoteSettings{RecordingRetentionDays: DefaultRemoteRecordingRetentionDays}
	var at time.Time
	err := tx.QueryRow(ctx, `
		select r.enabled, r.unattended_enabled, r.recording_enabled, r.recording_retention_days,
		       r.updated_at, coalesce(u.email, '')
		from remote_connect_settings r
		left join users u on u.id = r.updated_by
		where r.tenant_id = $1`, tenantID,
	).Scan(&s.Enabled, &s.UnattendedEnabled, &s.RecordingEnabled, &s.RecordingRetentionDays, &at, &s.UpdatedByEmail)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return RemoteSettings{}, fmt.Errorf("store: remote settings: %w", err)
	}
	s.UpdatedAt = &at
	return s, nil
}

// SetRemoteSettingsTx stores the settings.
func SetRemoteSettingsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, s RemoteSettings, by *uuid.UUID, now time.Time) error {
	if s.RecordingRetentionDays == 0 {
		s.RecordingRetentionDays = DefaultRemoteRecordingRetentionDays
	}
	_, err := tx.Exec(ctx, `
		insert into remote_connect_settings
			(tenant_id, enabled, unattended_enabled, recording_enabled, recording_retention_days, updated_by, updated_at)
		values ($1, $2, $3, $4, $5, $6, $7)
		on conflict (tenant_id) do update
		set enabled = excluded.enabled,
		    unattended_enabled = excluded.unattended_enabled,
		    recording_enabled = excluded.recording_enabled,
		    recording_retention_days = excluded.recording_retention_days,
		    updated_by = excluded.updated_by,
		    updated_at = excluded.updated_at`,
		tenantID, s.Enabled, s.UnattendedEnabled, s.RecordingEnabled, s.RecordingRetentionDays, by, now)
	if err != nil {
		return fmt.Errorf("store: set remote settings: %w", err)
	}
	return nil
}

// RemoteTagFor returns a device's server/kiosk tag, or "".
func (db *DB) RemoteTagFor(ctx context.Context, tenantID, deviceID uuid.UUID) (string, error) {
	var tag string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		tag, err = RemoteTagTx(ctx, tx, tenantID, deviceID)
		return err
	})
	return tag, err
}

// RemoteTagTx reads a device's tag inside a transaction.
func RemoteTagTx(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID) (string, error) {
	var tag string
	err := tx.QueryRow(ctx, `select tag from device_remote_tags where tenant_id = $1 and device_id = $2`,
		tenantID, deviceID).Scan(&tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: remote tag: %w", err)
	}
	return tag, nil
}

// SetRemoteTagTx sets or (with "") clears a device's tag.
func SetRemoteTagTx(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, tag string, by *uuid.UUID, now time.Time) error {
	var err error
	if tag == "" {
		_, err = tx.Exec(ctx, `delete from device_remote_tags where tenant_id = $1 and device_id = $2`, tenantID, deviceID)
	} else {
		_, err = tx.Exec(ctx, `
			insert into device_remote_tags (tenant_id, device_id, tag, set_by, set_at)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, device_id) do update
			set tag = excluded.tag, set_by = excluded.set_by, set_at = excluded.set_at`,
			tenantID, deviceID, tag, by, now)
	}
	if err != nil {
		return fmt.Errorf("store: set remote tag: %w", err)
	}
	return nil
}

// RemoteSession is one session row.
type RemoteSession struct {
	ID                    uuid.UUID  `json:"id"`
	TenantID              uuid.UUID  `json:"-"`
	DeviceID              uuid.UUID  `json:"device_id"`
	Hostname              string     `json:"hostname"`
	TechnicianID          *uuid.UUID `json:"technician_id,omitempty"`
	TechnicianEmail       string     `json:"technician_email"`
	TechnicianName        string     `json:"technician_name"`
	Reason                string     `json:"reason"`
	Ticket                string     `json:"ticket"`
	CapabilitiesRequested []string   `json:"capabilities_requested"`
	CapabilitiesGranted   []string   `json:"capabilities_granted"`
	CapabilitiesUsed      []string   `json:"capabilities_used"`
	Unattended            bool       `json:"unattended"`
	ApprovalID            *uuid.UUID `json:"approval_id,omitempty"`
	State                 string     `json:"state"`
	Consent               string     `json:"consent"`
	LocalUser             string     `json:"local_user"`
	Recorded              bool       `json:"recorded"`
	RecordingExpiresAt    *time.Time `json:"recording_expires_at,omitempty"`
	// TokenHash is the SHA-256 of the grant token. Never serialised.
	TokenHash    []byte     `json:"-"`
	CommandID    *uuid.UUID `json:"-"`
	RequestedAt  time.Time  `json:"requested_at"`
	DispatchedAt *time.Time `json:"dispatched_at,omitempty"`
	PromptBy     *time.Time `json:"prompt_by,omitempty"`
	PromptedAt   *time.Time `json:"prompted_at,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	ExpiresAt    time.Time  `json:"expires_at"`
	EndReason    string     `json:"end_reason"`
	EndedBy      string     `json:"ended_by"`
}

const remoteSessionColumns = `
	s.id, s.tenant_id, s.device_id, coalesce(d.hostname, ''), s.technician_id, s.technician_email,
	s.technician_name, s.reason, s.ticket, s.capabilities_requested, s.capabilities_granted,
	s.capabilities_used, s.unattended, s.approval_id, s.state, s.consent, s.local_user, s.recorded,
	s.recording_expires_at, s.grant_token_hash, s.command_id, s.requested_at, s.dispatched_at,
	s.prompt_by, s.prompted_at, s.decided_at, s.started_at, s.ended_at, s.expires_at,
	s.end_reason, s.ended_by`

func scanRemoteSession(row pgx.Row) (RemoteSession, error) {
	var s RemoteSession
	err := row.Scan(&s.ID, &s.TenantID, &s.DeviceID, &s.Hostname, &s.TechnicianID, &s.TechnicianEmail,
		&s.TechnicianName, &s.Reason, &s.Ticket, &s.CapabilitiesRequested, &s.CapabilitiesGranted,
		&s.CapabilitiesUsed, &s.Unattended, &s.ApprovalID, &s.State, &s.Consent, &s.LocalUser, &s.Recorded,
		&s.RecordingExpiresAt, &s.TokenHash, &s.CommandID, &s.RequestedAt, &s.DispatchedAt,
		&s.PromptBy, &s.PromptedAt, &s.DecidedAt, &s.StartedAt, &s.EndedAt, &s.ExpiresAt,
		&s.EndReason, &s.EndedBy)
	if s.CapabilitiesGranted == nil {
		s.CapabilitiesGranted = []string{}
	}
	if s.CapabilitiesUsed == nil {
		s.CapabilitiesUsed = []string{}
	}
	return s, err
}

// InsertRemoteSessionTx stores a new session.
func InsertRemoteSessionTx(ctx context.Context, tx pgx.Tx, s RemoteSession) error {
	_, err := tx.Exec(ctx, `
		insert into remote_sessions
			(id, tenant_id, device_id, technician_id, technician_email, technician_name, reason, ticket,
			 capabilities_requested, unattended, approval_id, state, consent, recorded, grant_token_hash,
			 requested_at, expires_at)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		s.ID, s.TenantID, s.DeviceID, s.TechnicianID, s.TechnicianEmail, s.TechnicianName, s.Reason, s.Ticket,
		s.CapabilitiesRequested, s.Unattended, s.ApprovalID, s.State, s.Consent, s.Recorded, s.TokenHash,
		s.RequestedAt, s.ExpiresAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrRemoteSessionLive
	}
	if err != nil {
		return fmt.Errorf("store: insert remote session: %w", err)
	}
	return nil
}

// RemoteSessionTx reads one session, locking it when forUpdate is set.
func RemoteSessionTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, forUpdate bool) (RemoteSession, error) {
	q := `select ` + remoteSessionColumns + `
		from remote_sessions s
		left join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
		where s.tenant_id = $1 and s.id = $2`
	if forUpdate {
		q += ` for update of s`
	}
	s, err := scanRemoteSession(tx.QueryRow(ctx, q, tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RemoteSession{}, ErrRemoteSessionNotFound
	}
	if err != nil {
		return RemoteSession{}, fmt.Errorf("store: remote session: %w", err)
	}
	return s, nil
}

// GetRemoteSession reads one session.
func (db *DB) GetRemoteSession(ctx context.Context, tenantID, id uuid.UUID) (RemoteSession, error) {
	var s RemoteSession
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		s, err = RemoteSessionTx(ctx, tx, tenantID, id, false)
		return err
	})
	return s, err
}

// UpdateRemoteSessionTx writes every field that changes over a session's life.
func UpdateRemoteSessionTx(ctx context.Context, tx pgx.Tx, s RemoteSession) error {
	tag, err := tx.Exec(ctx, `
		update remote_sessions set
			state = $3, consent = $4, local_user = $5, capabilities_granted = $6, capabilities_used = $7,
			approval_id = $8, recorded = $9, recording_expires_at = $10, grant_token_hash = $11,
			command_id = $12, dispatched_at = $13, prompt_by = $14, prompted_at = $15, decided_at = $16,
			started_at = $17, ended_at = $18, expires_at = $19, end_reason = $20, ended_by = $21
		where tenant_id = $1 and id = $2`,
		s.TenantID, s.ID, s.State, s.Consent, s.LocalUser, nonNilStrings(s.CapabilitiesGranted),
		nonNilStrings(s.CapabilitiesUsed), s.ApprovalID, s.Recorded, s.RecordingExpiresAt, s.TokenHash,
		s.CommandID, s.DispatchedAt, s.PromptBy, s.PromptedAt, s.DecidedAt, s.StartedAt, s.EndedAt,
		s.ExpiresAt, s.EndReason, s.EndedBy)
	if err != nil {
		return fmt.Errorf("store: update remote session: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrRemoteSessionNotFound
	}
	return nil
}

// RemoteSessionFilter narrows the history.
type RemoteSessionFilter struct {
	DeviceID uuid.UUID
	// TechnicianID limits the list to one technician's sessions.
	TechnicianID uuid.UUID
	Limit        int
}

// ListRemoteSessions returns sessions, newest first.
func (db *DB) ListRemoteSessions(ctx context.Context, tenantID uuid.UUID, f RemoteSessionFilter) ([]RemoteSession, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	out := []RemoteSession{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		args := []any{tenantID, f.Limit}
		where := `s.tenant_id = $1`
		if f.DeviceID != uuid.Nil {
			args = append(args, f.DeviceID)
			where += fmt.Sprintf(` and s.device_id = $%d`, len(args))
		}
		if f.TechnicianID != uuid.Nil {
			args = append(args, f.TechnicianID)
			where += fmt.Sprintf(` and s.technician_id = $%d`, len(args))
		}
		rows, err := tx.Query(ctx, `select `+remoteSessionColumns+`
			from remote_sessions s
			left join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
			where `+where+`
			order by s.requested_at desc
			limit $2`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanRemoteSession(rows)
			if err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list remote sessions: %w", err)
	}
	return out, nil
}

// LiveRemoteSessionIDsTx lists a tenant's live sessions.
func LiveRemoteSessionIDsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `select id from remote_sessions
		where tenant_id = $1 and state in ('requested', 'prompted', 'accepted', 'active')`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("store: live remote sessions: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// RemoteSessionByApprovalTx finds the session an unattended approval is for.
func RemoteSessionByApprovalTx(ctx context.Context, tx pgx.Tx, tenantID, approvalID uuid.UUID) (RemoteSession, error) {
	s, err := scanRemoteSession(tx.QueryRow(ctx, `select `+remoteSessionColumns+`
		from remote_sessions s
		left join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
		where s.tenant_id = $1 and s.approval_id = $2
		for update of s`, tenantID, approvalID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RemoteSession{}, ErrRemoteSessionNotFound
	}
	if err != nil {
		return RemoteSession{}, fmt.Errorf("store: remote session by approval: %w", err)
	}
	return s, nil
}

// RemoteParties is what the technician card is made of.
type RemoteParties struct {
	TechnicianName  string
	TechnicianEmail string
	Organisation    string
	Hostname        string
	DeviceRetired   bool
}

// RemotePartiesTx reads the technician's name, the workspace's name and the
// device, for the card the person at the device is shown.
func RemotePartiesTx(ctx context.Context, tx pgx.Tx, tenantID, userID, deviceID uuid.UUID) (RemoteParties, error) {
	var p RemoteParties
	err := tx.QueryRow(ctx, `
		select coalesce(u.display_name, ''), u.email, t.name
		from users u join tenants t on t.id = u.tenant_id
		where u.tenant_id = $1 and u.id = $2`, tenantID, userID,
	).Scan(&p.TechnicianName, &p.TechnicianEmail, &p.Organisation)
	if err != nil {
		return RemoteParties{}, fmt.Errorf("store: remote technician: %w", err)
	}
	var retired *time.Time
	err = tx.QueryRow(ctx, `select hostname, retired_at from devices where tenant_id = $1 and id = $2`,
		tenantID, deviceID).Scan(&p.Hostname, &retired)
	if errors.Is(err, pgx.ErrNoRows) {
		return RemoteParties{}, ErrDeviceNotFound
	}
	if err != nil {
		return RemoteParties{}, fmt.Errorf("store: remote device: %w", err)
	}
	p.DeviceRetired = retired != nil
	return p, nil
}

// InsertCommandTx queues a device command inside a transaction the caller
// holds -- CreateCommand's insert, for a caller whose command must commit
// with something else. created_at is the application clock for the same
// reason CreateCommand's is: the long-poll cursor is.
func InsertCommandTx(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, kind string,
	payload json.RawMessage, createdBy *uuid.UUID, now time.Time) (uuid.UUID, error) {
	id := NewID()
	_, err := tx.Exec(ctx, `
		insert into device_commands (id, tenant_id, device_id, kind, payload, created_by, created_at)
		values ($1, $2, $3, $4, $5, $6, $7)`,
		id, tenantID, deviceID, kind, []byte(payload), createdBy, now.UTC())
	if err != nil {
		return uuid.Nil, fmt.Errorf("store: queue command: %w", err)
	}
	return id, nil
}

// --- Signalling mailbox ------------------------------------------------------

// RemoteSignalRow is one message in the mailbox.
type RemoteSignalRow struct {
	Seq  int64
	Kind string
	Body string
}

// PostRemoteSignal leaves a message for the other side.
func (db *DB) PostRemoteSignal(ctx context.Context, tenantID, sessionID uuid.UUID, sender, kind, body string) (int64, error) {
	var seq int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into remote_session_signals (tenant_id, session_id, sender, kind, body)
			values ($1, $2, $3, $4, $5) returning id`,
			tenantID, sessionID, sender, kind, body).Scan(&seq)
	})
	if err != nil {
		return 0, fmt.Errorf("store: post remote signal: %w", err)
	}
	return seq, nil
}

// TakeRemoteSignals deletes the messages from sender the recipient has
// acknowledged (seq <= after) and returns those after it, oldest first. The
// acknowledgement is the recipient's next poll, so a reply lost on the way
// is sent again and nothing is kept once read.
func (db *DB) TakeRemoteSignals(ctx context.Context, tenantID, sessionID uuid.UUID, sender string, after int64) ([]RemoteSignalRow, error) {
	var out []RemoteSignalRow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if after > 0 {
			if _, err := tx.Exec(ctx, `
				delete from remote_session_signals
				where tenant_id = $1 and session_id = $2 and sender = $3 and id <= $4`,
				tenantID, sessionID, sender, after); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `
			select id, kind, body from remote_session_signals
			where tenant_id = $1 and session_id = $2 and sender = $3 and id > $4
			order by id`, tenantID, sessionID, sender, after)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RemoteSignalRow
			if err := rows.Scan(&r.Seq, &r.Kind, &r.Body); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: take remote signals: %w", err)
	}
	return out, nil
}

// DeleteRemoteSignalsTx empties a session's mailbox.
func DeleteRemoteSignalsTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID uuid.UUID) error {
	if _, err := tx.Exec(ctx, `delete from remote_session_signals where tenant_id = $1 and session_id = $2`,
		tenantID, sessionID); err != nil {
		return fmt.Errorf("store: delete remote signals: %w", err)
	}
	return nil
}

// RemoteSessionRef names one session for the sweep.
type RemoteSessionRef struct {
	TenantID  uuid.UUID
	SessionID uuid.UUID
}

// RemoteSessionsDue lists live sessions that may have passed a deadline, or
// that wait on an approval which may have been decided, across every tenant.
// The sweep re-reads each one under its tenant and a row lock before it acts,
// so a candidate that is no longer due is left alone.
//
// InSystem because the sweep is not acting for any one tenant; it reads ids
// and nothing else.
func (db *DB) RemoteSessionsDue(ctx context.Context, now time.Time, consentGrace, connectWindow time.Duration) ([]RemoteSessionRef, error) {
	var out []RemoteSessionRef
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.tenant_id, s.id from remote_sessions s
			left join change_approvals a on a.tenant_id = s.tenant_id and a.id = s.approval_id
			where s.state in ('requested', 'prompted', 'accepted', 'active')
			  and (
			        s.expires_at <= $1
			     or (s.state = 'requested' and s.prompt_by is not null and s.prompt_by <= $1)
			     or (s.state = 'prompted' and s.prompted_at + $2::interval <= $1)
			     or (s.state = 'accepted' and greatest(s.decided_at, s.dispatched_at) + $3::interval <= $1)
			     or (s.state = 'requested' and s.dispatched_at is null and a.status is not null
			         and a.status not in ('pending', 'approved'))
			  )
			limit 500`, now, consentGrace, connectWindow)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RemoteSessionRef
			if err := rows.Scan(&r.TenantID, &r.SessionID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: remote sessions due: %w", err)
	}
	return out, nil
}

// ChangeApprovalStatusTx reads one change approval's status.
func ChangeApprovalStatusTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (string, error) {
	var status string
	err := tx.QueryRow(ctx, `select status from change_approvals where tenant_id = $1 and id = $2`,
		tenantID, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrChangeApprovalNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: change approval status: %w", err)
	}
	return status, nil
}
