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

// IT operations (0113): the per-tenant capability switches, device
// isolations, file retrievals and the quiet-FIM roll-up. The rules -- who may,
// what an option may say, when a code is due -- live in internal/server/itops
// and the console API; this file only reads and writes rows.

// --- Capability switches ------------------------------------------------------

// TenantCapability is one switch. A capability never touched reads as off,
// with empty options.
type TenantCapability struct {
	Name           string          `json:"name"`
	Enabled        bool            `json:"enabled"`
	Options        json.RawMessage `json:"options"`
	ChangedBy      *uuid.UUID      `json:"changed_by,omitempty"`
	ChangedByEmail string          `json:"changed_by_email,omitempty"`
	ChangedAt      *time.Time      `json:"changed_at,omitempty"`
}

// TenantCapabilities returns every switch the tenant has ever touched, by
// name. A name absent from the map is off.
func (db *DB) TenantCapabilities(ctx context.Context, tenantID uuid.UUID) (map[string]TenantCapability, error) {
	out := map[string]TenantCapability{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select c.capability, c.enabled, c.options, c.changed_by, coalesce(u.email, ''), c.changed_at
			from tenant_capabilities c
			left join users u on u.tenant_id = c.tenant_id and u.id = c.changed_by
			where c.tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c TenantCapability
			var at time.Time
			if err := rows.Scan(&c.Name, &c.Enabled, &c.Options, &c.ChangedBy, &c.ChangedByEmail, &at); err != nil {
				return err
			}
			c.ChangedAt = &at
			out[c.Name] = c
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: tenant capabilities: %w", err)
	}
	return out, nil
}

// GetTenantCapability reads one switch; off with '{}' options when untouched.
func (db *DB) GetTenantCapability(ctx context.Context, tenantID uuid.UUID, name string) (TenantCapability, error) {
	all, err := db.TenantCapabilities(ctx, tenantID)
	if err != nil {
		return TenantCapability{}, err
	}
	if c, ok := all[name]; ok {
		return c, nil
	}
	return TenantCapability{Name: name, Options: json.RawMessage(`{}`)}, nil
}

// TenantCapabilityEnabledTx reads one switch inside a transaction the caller
// holds. A switch never touched is off.
func TenantCapabilityEnabledTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, name string) (bool, error) {
	var on bool
	err := tx.QueryRow(ctx, `
		select enabled from tenant_capabilities where tenant_id = $1 and capability = $2`,
		tenantID, name).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: tenant capability: %w", err)
	}
	return on, nil
}

// SetTenantCapability writes one switch and its options.
func (db *DB) SetTenantCapability(ctx context.Context, tenantID uuid.UUID, name string, enabled bool,
	options json.RawMessage, by uuid.UUID) (TenantCapability, error) {
	if len(options) == 0 {
		options = json.RawMessage(`{}`)
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_capabilities (tenant_id, capability, enabled, options, changed_by, changed_at)
			values ($1, $2, $3, $4, $5, now())
			on conflict (tenant_id, capability) do update
			set enabled = excluded.enabled, options = excluded.options,
			    changed_by = excluded.changed_by, changed_at = excluded.changed_at`,
			tenantID, name, enabled, []byte(options), by)
		return err
	})
	if err != nil {
		return TenantCapability{}, fmt.Errorf("store: set tenant capability: %w", err)
	}
	return db.GetTenantCapability(ctx, tenantID, name)
}

// --- Device isolation ---------------------------------------------------------

// Isolation statuses.
const (
	IsolationPending  = "pending"
	IsolationActive   = "active"
	IsolationReleased = "released"
	IsolationExpired  = "expired"
	IsolationFailed   = "failed"
)

// ErrAlreadyIsolated means the device has an isolation in force.
var ErrAlreadyIsolated = errors.New("store: the device is already isolated")

// ErrNotIsolated means the device has no isolation in force.
var ErrNotIsolated = errors.New("store: the device is not isolated")

// DeviceIsolation is one isolation of one device.
type DeviceIsolation struct {
	ID               uuid.UUID       `json:"id"`
	DeviceID         uuid.UUID       `json:"device_id"`
	Status           string          `json:"status"`
	Reason           string          `json:"reason"`
	RequestedBy      *uuid.UUID      `json:"-"`
	RequestedByEmail string          `json:"requested_by_email,omitempty"`
	RequestedAt      time.Time       `json:"requested_at"`
	ExpiresAt        time.Time       `json:"expires_at"`
	Allow            json.RawMessage `json:"allow"`
	AllowDNS         bool            `json:"allow_dns"`
	AppliedAt        *time.Time      `json:"applied_at,omitempty"`
	Backend          string          `json:"backend,omitempty"`
	ReleasedAt       *time.Time      `json:"released_at,omitempty"`
	ReleasedBy       *uuid.UUID      `json:"-"`
	ReleasedByEmail  string          `json:"released_by_email,omitempty"`
	ReleaseReason    string          `json:"release_reason,omitempty"`
	ReleaseMethod    string          `json:"release_method,omitempty"`
	ReleaseCodes     int             `json:"release_codes_issued"`
	LastError        string          `json:"last_error,omitempty"`
	// ControlPathScope is who on the device can still reach the control
	// plane and its proxy, as the device reported it
	// (protocol.IsolationScope); empty when it has not said.
	ControlPathScope string `json:"control_path_scope,omitempty"`
}

// Open reports whether the isolation is still in force.
func (i DeviceIsolation) Open() bool {
	return i.Status == IsolationPending || i.Status == IsolationActive
}

const isolationColumns = `
	i.id, i.device_id, i.status, i.reason, i.requested_by, coalesce(rq.email, ''), i.requested_at,
	i.expires_at, i.allow, i.allow_dns, i.applied_at, coalesce(i.backend, ''), i.released_at,
	i.released_by, coalesce(rl.email, ''), coalesce(i.release_reason, ''), coalesce(i.release_method, ''),
	i.release_codes_issued, coalesce(i.last_error, ''), coalesce(i.control_path_scope, '')`

const isolationFrom = `
	from device_isolations i
	left join users rq on rq.tenant_id = i.tenant_id and rq.id = i.requested_by
	left join users rl on rl.tenant_id = i.tenant_id and rl.id = i.released_by`

func scanIsolation(row pgx.Row) (DeviceIsolation, error) {
	var i DeviceIsolation
	err := row.Scan(&i.ID, &i.DeviceID, &i.Status, &i.Reason, &i.RequestedBy, &i.RequestedByEmail,
		&i.RequestedAt, &i.ExpiresAt, &i.Allow, &i.AllowDNS, &i.AppliedAt, &i.Backend, &i.ReleasedAt,
		&i.ReleasedBy, &i.ReleasedByEmail, &i.ReleaseReason, &i.ReleaseMethod, &i.ReleaseCodes, &i.LastError,
		&i.ControlPathScope)
	return i, err
}

// expireIsolationsTx closes isolations whose time is up. The device lifts
// them on its own clock; this keeps the record in step, so "in force" on the
// server never outlives what the device enforces. Returns the rows closed.
func expireIsolationsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, deviceID *uuid.UUID) ([]DeviceIsolation, error) {
	rows, err := tx.Query(ctx, `
		update device_isolations
		set status = 'expired', released_at = expires_at, release_method = 'expiry', updated_at = now()
		where tenant_id = $1 and ($2::uuid is null or device_id = $2)
		  and status in ('pending', 'active') and expires_at <= now()
		returning id`, tenantID, deviceID)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []DeviceIsolation
	for _, id := range ids {
		i, err := scanIsolation(tx.QueryRow(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.id = $2`, tenantID, id))
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, nil
}

// ExpireIsolations closes the tenant's isolations whose time is up (one
// device, or all when deviceID is nil) and returns them.
func (db *DB) ExpireIsolations(ctx context.Context, tenantID uuid.UUID, deviceID *uuid.UUID) ([]DeviceIsolation, error) {
	var out []DeviceIsolation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = expireIsolationsTx(ctx, tx, tenantID, deviceID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: expire isolations: %w", err)
	}
	return out, nil
}

// NewIsolation is what an administrator orders.
type NewIsolation struct {
	DeviceID    uuid.UUID
	Reason      string
	RequestedBy uuid.UUID
	ExpiresAt   time.Time
	Allow       json.RawMessage
	AllowDNS    bool
}

// CreateIsolation records an isolation as pending. ErrAlreadyIsolated when
// one is in force (an expired one is closed first, so it does not block).
func (db *DB) CreateIsolation(ctx context.Context, tenantID uuid.UUID, in NewIsolation) (DeviceIsolation, error) {
	if len(in.Allow) == 0 {
		in.Allow = json.RawMessage(`[]`)
	}
	var out DeviceIsolation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := expireIsolationsTx(ctx, tx, tenantID, &in.DeviceID); err != nil {
			return err
		}
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into device_isolations (id, tenant_id, device_id, reason, requested_by, expires_at, allow, allow_dns)
			values ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, tenantID, in.DeviceID, in.Reason, in.RequestedBy, in.ExpiresAt, []byte(in.Allow), in.AllowDNS); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrAlreadyIsolated
			}
			return err
		}
		var err error
		out, err = scanIsolation(tx.QueryRow(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, ErrAlreadyIsolated) {
		return DeviceIsolation{}, err
	}
	if err != nil {
		return DeviceIsolation{}, fmt.Errorf("store: create isolation: %w", err)
	}
	return out, nil
}

// OpenIsolation returns the isolation in force for a device, nil for none.
// Expired ones are closed first.
func (db *DB) OpenIsolation(ctx context.Context, tenantID, deviceID uuid.UUID) (*DeviceIsolation, error) {
	var out *DeviceIsolation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := expireIsolationsTx(ctx, tx, tenantID, &deviceID); err != nil {
			return err
		}
		i, err := scanIsolation(tx.QueryRow(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.device_id = $2 and i.status in ('pending', 'active')`, tenantID, deviceID))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &i
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: open isolation: %w", err)
	}
	return out, nil
}

// DeviceIsolations returns a device's isolations, newest first.
func (db *DB) DeviceIsolations(ctx context.Context, tenantID, deviceID uuid.UUID, limit int) ([]DeviceIsolation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	out := []DeviceIsolation{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := expireIsolationsTx(ctx, tx, tenantID, &deviceID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.device_id = $2
			order by i.requested_at desc limit $3`, tenantID, deviceID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			i, err := scanIsolation(rows)
			if err != nil {
				return err
			}
			out = append(out, i)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: device isolations: %w", err)
	}
	return out, nil
}

// ReleaseIsolation ends the device's isolation from the console.
// ErrNotIsolated when none is in force.
func (db *DB) ReleaseIsolation(ctx context.Context, tenantID, deviceID, by uuid.UUID, reason string) (DeviceIsolation, error) {
	var out DeviceIsolation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := expireIsolationsTx(ctx, tx, tenantID, &deviceID); err != nil {
			return err
		}
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			update device_isolations
			set status = 'released', released_at = now(), released_by = $3, release_reason = $4,
			    release_method = 'console', updated_at = now()
			where tenant_id = $1 and device_id = $2 and status in ('pending', 'active')
			returning id`, tenantID, deviceID, by, reason).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotIsolated
		}
		if err != nil {
			return err
		}
		out, err = scanIsolation(tx.QueryRow(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, ErrNotIsolated) {
		return DeviceIsolation{}, err
	}
	if err != nil {
		return DeviceIsolation{}, fmt.Errorf("store: release isolation: %w", err)
	}
	return out, nil
}

// NextIsolationReleaseCode reserves the sequence number of the next offline
// release code for the device's isolation in force. ErrNotIsolated when none.
func (db *DB) NextIsolationReleaseCode(ctx context.Context, tenantID, deviceID uuid.UUID) (DeviceIsolation, int64, error) {
	var out DeviceIsolation
	var seq int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := expireIsolationsTx(ctx, tx, tenantID, &deviceID); err != nil {
			return err
		}
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			update device_isolations
			set release_codes_issued = release_codes_issued + 1, updated_at = now()
			where tenant_id = $1 and device_id = $2 and status in ('pending', 'active')
			returning id, release_codes_issued - 1`, tenantID, deviceID).Scan(&id, &seq)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotIsolated
		}
		if err != nil {
			return err
		}
		out, err = scanIsolation(tx.QueryRow(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, ErrNotIsolated) {
		return DeviceIsolation{}, 0, err
	}
	if err != nil {
		return DeviceIsolation{}, 0, fmt.Errorf("store: next release code: %w", err)
	}
	return out, seq, nil
}

// IsolationReportInput is what a device said about one isolation.
type IsolationReportInput struct {
	IsolationID uuid.UUID
	State       string // applied | failed | released | expired
	Method      string
	At          time.Time
	Backend     string
	Error       string
	// ControlPathScope is one of protocol.IsolationScope's values, or empty
	// (unknown; the stored value is left as it was).
	ControlPathScope string
}

// RecordIsolationReport applies a device's report to its own isolation.
// Idempotent: a report repeated, or arriving after the console already closed
// the row, changes nothing. changed is true when the status moved.
func (db *DB) RecordIsolationReport(ctx context.Context, tenantID, deviceID uuid.UUID, in IsolationReportInput) (DeviceIsolation, bool, error) {
	var out DeviceIsolation
	var changed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var tag pgconn.CommandTag
		var err error
		switch in.State {
		case "applied":
			tag, err = tx.Exec(ctx, `
				update device_isolations
				set status = 'active', applied_at = coalesce(applied_at, $4), backend = nullif($5, ''),
				    last_error = nullif(left($6, 1000), ''),
				    control_path_scope = coalesce(nullif($7, ''), control_path_scope), updated_at = now()
				where tenant_id = $1 and device_id = $2 and id = $3 and status = 'pending'`,
				tenantID, deviceID, in.IsolationID, in.At, in.Backend, in.Error, in.ControlPathScope)
			if err == nil && tag.RowsAffected() == 0 {
				// Re-applied after a restart, or the scope moved: keep the
				// backend and the scope current.
				_, err = tx.Exec(ctx, `
					update device_isolations set backend = coalesce(nullif($4, ''), backend),
					    control_path_scope = coalesce(nullif($5, ''), control_path_scope)
					where tenant_id = $1 and device_id = $2 and id = $3 and status = 'active'`,
					tenantID, deviceID, in.IsolationID, in.Backend, in.ControlPathScope)
			}
		case "failed":
			tag, err = tx.Exec(ctx, `
				update device_isolations
				set status = 'failed', last_error = left($4, 1000), backend = coalesce(nullif($5, ''), backend),
				    released_at = coalesce(released_at, now()), updated_at = now()
				where tenant_id = $1 and device_id = $2 and id = $3 and status in ('pending', 'active')`,
				tenantID, deviceID, in.IsolationID, in.Error, in.Backend)
		case "released":
			method := in.Method
			if method != "offline_code" && method != "uninstall" && method != "console" {
				method = "console"
			}
			tag, err = tx.Exec(ctx, `
				update device_isolations
				set status = 'released', released_at = $4, release_method = $5, updated_at = now()
				where tenant_id = $1 and device_id = $2 and id = $3 and status in ('pending', 'active')`,
				tenantID, deviceID, in.IsolationID, in.At, method)
		case "expired":
			tag, err = tx.Exec(ctx, `
				update device_isolations
				set status = 'expired', released_at = least($4, expires_at), release_method = 'expiry', updated_at = now()
				where tenant_id = $1 and device_id = $2 and id = $3 and status in ('pending', 'active')`,
				tenantID, deviceID, in.IsolationID, in.At)
		default:
			return fmt.Errorf("unknown isolation state %q", in.State)
		}
		if err != nil {
			return err
		}
		changed = tag.RowsAffected() > 0
		out, err = scanIsolation(tx.QueryRow(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.device_id = $2 and i.id = $3`, tenantID, deviceID, in.IsolationID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotIsolated
		}
		return err
	})
	if errors.Is(err, ErrNotIsolated) {
		return DeviceIsolation{}, false, err
	}
	if err != nil {
		return DeviceIsolation{}, false, fmt.Errorf("store: isolation report: %w", err)
	}
	return out, changed, nil
}

// --- File retrieval -----------------------------------------------------------

// Retrieval statuses.
const (
	RetrievalRequested = "requested"
	RetrievalUploaded  = "uploaded"
	RetrievalFailed    = "failed"
	RetrievalExpired   = "expired"
)

// ErrRetrievalNotFound means no such retrieval for this tenant (or device),
// or none in the state the caller needs.
var ErrRetrievalNotFound = errors.New("store: no such file retrieval")

// FileRetrieval is one request for an original file.
type FileRetrieval struct {
	ID               uuid.UUID  `json:"id"`
	IncidentID       uuid.UUID  `json:"incident_id"`
	EventID          uuid.UUID  `json:"event_id"`
	DeviceID         uuid.UUID  `json:"device_id"`
	Hostname         string     `json:"hostname,omitempty"`
	Path             string     `json:"path"`
	Reason           string     `json:"reason"`
	Status           string     `json:"status"`
	RequestedBy      *uuid.UUID `json:"-"`
	RequestedByEmail string     `json:"requested_by_email,omitempty"`
	RequestedAt      time.Time  `json:"requested_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	MaxBytes         int64      `json:"max_bytes"`
	SizeBytes        *int64     `json:"size_bytes,omitempty"`
	SHA256           string     `json:"sha256,omitempty"`
	UploadedAt       *time.Time `json:"uploaded_at,omitempty"`
	Error            string     `json:"error,omitempty"`
	// EmployeeNotified is what the analyst asked for at request time.
	EmployeeNotified bool `json:"employee_notified"`
	// AgentNotified is what the agent reported it did: true when a desktop
	// notice was shown to the person, false when it could not (no notifier
	// on that OS, or none was asked for), nil until the agent has answered.
	AgentNotified *bool `json:"agent_notified"`
	// NotifyReason is why the agent showed no notice: one of the
	// NoticeReasons, nil when one was shown or none was asked for.
	NotifyReason *string    `json:"notify_reason"`
	CommandID    *uuid.UUID `json:"-"`
	Downloads    int        `json:"downloads"`
}

const retrievalColumns = `
	f.id, f.incident_id, f.event_id, f.device_id, coalesce(d.hostname, ''), f.path, f.reason,
	case when f.status in ('requested', 'uploaded') and f.expires_at <= now() then 'expired' else f.status end,
	f.requested_by, coalesce(u.email, ''), f.requested_at, f.expires_at, f.max_bytes, f.size_bytes,
	coalesce(f.sha256, ''), f.uploaded_at, coalesce(f.error, ''), f.employee_notified, f.agent_notified, f.notify_reason, f.command_id, f.downloads`

const retrievalFrom = `
	from file_retrievals f
	left join devices d on d.tenant_id = f.tenant_id and d.id = f.device_id
	left join users u on u.tenant_id = f.tenant_id and u.id = f.requested_by`

func scanRetrieval(row pgx.Row) (FileRetrieval, error) {
	var f FileRetrieval
	err := row.Scan(&f.ID, &f.IncidentID, &f.EventID, &f.DeviceID, &f.Hostname, &f.Path, &f.Reason, &f.Status,
		&f.RequestedBy, &f.RequestedByEmail, &f.RequestedAt, &f.ExpiresAt, &f.MaxBytes, &f.SizeBytes,
		&f.SHA256, &f.UploadedAt, &f.Error, &f.EmployeeNotified, &f.AgentNotified, &f.NotifyReason, &f.CommandID, &f.Downloads)
	return f, err
}

// RetrievalCandidate is a file an incident's events name on a device.
type RetrievalCandidate struct {
	EventID    uuid.UUID `json:"event_id"`
	Path       string    `json:"path"`
	DeviceID   uuid.UUID `json:"device_id"`
	Hostname   string    `json:"hostname,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

// IncidentFileCandidates lists the distinct (device, path) pairs an
// incident's events name, newest event first.
func (db *DB) IncidentFileCandidates(ctx context.Context, tenantID, incidentID uuid.UUID, limit int) ([]RetrievalCandidate, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	out := []RetrievalCandidate{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select * from (
				select distinct on (e.device_id, e.object_path)
				       e.id, e.object_path, e.device_id, coalesce(d.hostname, ''), e.occurred_at
				from events e
				left join devices d on d.tenant_id = e.tenant_id and d.id = e.device_id
				where e.tenant_id = $1 and e.incident_id = $2
				  and e.object_path is not null and e.object_path <> ''
				order by e.device_id, e.object_path, e.occurred_at desc
			) c
			order by c.occurred_at desc
			limit $3`, tenantID, incidentID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c RetrievalCandidate
			if err := rows.Scan(&c.EventID, &c.Path, &c.DeviceID, &c.Hostname, &c.OccurredAt); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: incident file candidates: %w", err)
	}
	return out, nil
}

// IncidentEventFile returns the path and device of one event of one
// incident. pgx.ErrNoRows when the event is not the incident's or names no
// file.
func (db *DB) IncidentEventFile(ctx context.Context, tenantID, incidentID, eventID uuid.UUID) (RetrievalCandidate, error) {
	var c RetrievalCandidate
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select e.id, e.object_path, e.device_id, coalesce(d.hostname, ''), e.occurred_at
			from events e
			left join devices d on d.tenant_id = e.tenant_id and d.id = e.device_id
			where e.tenant_id = $1 and e.incident_id = $2 and e.id = $3
			  and e.object_path is not null and e.object_path <> ''`,
			tenantID, incidentID, eventID).Scan(&c.EventID, &c.Path, &c.DeviceID, &c.Hostname, &c.OccurredAt)
	})
	return c, err
}

// NewRetrieval is a request for one file.
type NewRetrieval struct {
	IncidentID  uuid.UUID
	EventID     uuid.UUID
	DeviceID    uuid.UUID
	Path        string
	Reason      string
	RequestedBy uuid.UUID
	ExpiresAt   time.Time
	MaxBytes    int64
	Notify      bool
}

// CreateRetrieval records a request.
func (db *DB) CreateRetrieval(ctx context.Context, tenantID uuid.UUID, in NewRetrieval) (FileRetrieval, error) {
	var out FileRetrieval
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into file_retrievals (id, tenant_id, incident_id, event_id, device_id, path, reason,
			                             requested_by, expires_at, max_bytes, employee_notified)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, tenantID, in.IncidentID, in.EventID, in.DeviceID, in.Path, in.Reason,
			in.RequestedBy, in.ExpiresAt, in.MaxBytes, in.Notify); err != nil {
			return err
		}
		var err error
		out, err = scanRetrieval(tx.QueryRow(ctx, `select `+retrievalColumns+retrievalFrom+`
			where f.tenant_id = $1 and f.id = $2`, tenantID, id))
		return err
	})
	if err != nil {
		return FileRetrieval{}, fmt.Errorf("store: create retrieval: %w", err)
	}
	return out, nil
}

// SetRetrievalCommand records the command that asked the device.
func (db *DB) SetRetrievalCommand(ctx context.Context, tenantID, id, commandID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update file_retrievals set command_id = $3 where tenant_id = $1 and id = $2`,
			tenantID, id, commandID)
		return err
	})
}

// IncidentRetrievals lists an incident's retrievals, newest first.
func (db *DB) IncidentRetrievals(ctx context.Context, tenantID, incidentID uuid.UUID) ([]FileRetrieval, error) {
	out := []FileRetrieval{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+retrievalColumns+retrievalFrom+`
			where f.tenant_id = $1 and f.incident_id = $2
			order by f.requested_at desc limit 100`, tenantID, incidentID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanRetrieval(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: incident retrievals: %w", err)
	}
	return out, nil
}

// GetRetrieval reads one retrieval. ErrRetrievalNotFound when absent.
func (db *DB) GetRetrieval(ctx context.Context, tenantID, id uuid.UUID) (FileRetrieval, error) {
	var out FileRetrieval
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanRetrieval(tx.QueryRow(ctx, `select `+retrievalColumns+retrievalFrom+`
			where f.tenant_id = $1 and f.id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return FileRetrieval{}, ErrRetrievalNotFound
	}
	if err != nil {
		return FileRetrieval{}, fmt.Errorf("store: get retrieval: %w", err)
	}
	return out, nil
}

// PendingRetrievalFor returns a device's own retrieval awaiting its upload:
// requested, not expired. ErrRetrievalNotFound otherwise.
func (db *DB) PendingRetrievalFor(ctx context.Context, tenantID, deviceID, id uuid.UUID) (FileRetrieval, error) {
	var out FileRetrieval
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanRetrieval(tx.QueryRow(ctx, `select `+retrievalColumns+retrievalFrom+`
			where f.tenant_id = $1 and f.device_id = $2 and f.id = $3
			  and f.status = 'requested' and f.expires_at > now()`, tenantID, deviceID, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return FileRetrieval{}, ErrRetrievalNotFound
	}
	if err != nil {
		return FileRetrieval{}, fmt.Errorf("store: pending retrieval: %w", err)
	}
	return out, nil
}

// CompleteRetrieval stores the sealed file for a device's own pending
// retrieval. ErrRetrievalNotFound when it is not pending any more.
func (db *DB) CompleteRetrieval(ctx context.Context, tenantID, deviceID, id uuid.UUID, size int64, sum string, sealed []byte) (FileRetrieval, error) {
	var out FileRetrieval
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The workspace's storage quota (0534): a retrieved file is bytes
		// this server keeps on the workspace's behalf.
		if err := CheckStorageQuotaTx(ctx, tx, int64(len(sealed))); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			update file_retrievals
			set status = 'uploaded', size_bytes = $4, sha256 = $5, content_sealed = $6, uploaded_at = now(), error = null
			where tenant_id = $1 and device_id = $2 and id = $3 and status = 'requested' and expires_at > now()`,
			tenantID, deviceID, id, size, sum, sealed)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrRetrievalNotFound
		}
		out, err = scanRetrieval(tx.QueryRow(ctx, `select `+retrievalColumns+retrievalFrom+`
			where f.tenant_id = $1 and f.id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, ErrRetrievalNotFound) || errors.Is(err, ErrQuota) {
		return FileRetrieval{}, err
	}
	if err != nil {
		return FileRetrieval{}, fmt.Errorf("store: complete retrieval: %w", err)
	}
	return out, nil
}

// validNoticeReason reports whether r is a reason the agent may give for
// showing no notice; anything else is stored as "failed".
func validNoticeReason(r string) bool {
	switch r {
	case "no_session", "locked", "failed", "timeout", "no_notifier":
		return true
	}
	return false
}

// RecordRetrievalNotified stores what the agent reported about telling the
// person at the device, on the retrieval its command asked for. False when no
// retrieval matches the command.
func (db *DB) RecordRetrievalNotified(ctx context.Context, tenantID, deviceID, commandID uuid.UUID, notified bool, reason string) (bool, error) {
	if notified {
		reason = ""
	} else if !validNoticeReason(reason) {
		reason = "failed"
	}
	var ok bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update file_retrievals set agent_notified = $4, notify_reason = nullif($5, '')
			where tenant_id = $1 and device_id = $2 and command_id = $3`,
			tenantID, deviceID, commandID, notified, reason)
		ok = err == nil && tag.RowsAffected() > 0
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: record retrieval notified: %w", err)
	}
	return ok, nil
}

// FailRetrievalByCommand marks the retrieval a failed command asked for, with
// the device's reason. False when no pending retrieval matches.
func (db *DB) FailRetrievalByCommand(ctx context.Context, tenantID, deviceID, commandID uuid.UUID, reason string) (FileRetrieval, bool, error) {
	var out FileRetrieval
	var ok bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			update file_retrievals set status = 'failed', error = left($4, 1000)
			where tenant_id = $1 and device_id = $2 and command_id = $3 and status = 'requested'
			returning id`, tenantID, deviceID, commandID, reason).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		ok = true
		out, err = scanRetrieval(tx.QueryRow(ctx, `select `+retrievalColumns+retrievalFrom+`
			where f.tenant_id = $1 and f.id = $2`, tenantID, id))
		return err
	})
	if err != nil {
		return FileRetrieval{}, false, fmt.Errorf("store: fail retrieval: %w", err)
	}
	return out, ok, nil
}

// RetrievalContent returns an uploaded, unexpired retrieval's sealed bytes
// and counts the download. ErrRetrievalNotFound otherwise.
func (db *DB) RetrievalContent(ctx context.Context, tenantID, id uuid.UUID) (FileRetrieval, []byte, error) {
	var out FileRetrieval
	var sealed []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			update file_retrievals set downloads = downloads + 1
			where tenant_id = $1 and id = $2 and status = 'uploaded' and expires_at > now()
			  and content_sealed is not null
			returning content_sealed`, tenantID, id).Scan(&sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRetrievalNotFound
		}
		if err != nil {
			return err
		}
		out, err = scanRetrieval(tx.QueryRow(ctx, `select `+retrievalColumns+retrievalFrom+`
			where f.tenant_id = $1 and f.id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, ErrRetrievalNotFound) {
		return FileRetrieval{}, nil, err
	}
	if err != nil {
		return FileRetrieval{}, nil, fmt.Errorf("store: retrieval content: %w", err)
	}
	return out, sealed, nil
}

// PurgeExpiredRetrievals drops the file from every retrieval past its expiry,
// across tenants, and marks requested or uploaded ones expired. The row stays
// as the record of the request. Returns how many it touched.
func (db *DB) PurgeExpiredRetrievals(ctx context.Context) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update file_retrievals
			set content_sealed = null,
			    status = case when status in ('requested', 'uploaded') then 'expired' else status end
			where expires_at <= now()
			  and (content_sealed is not null or status in ('requested', 'uploaded'))`)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge expired retrievals: %w", err)
	}
	return n, nil
}

// --- Quiet FIM ----------------------------------------------------------------

// FIMGroup is one device's changes of one kind to one path on one day.
type FIMGroup struct {
	DeviceID        uuid.UUID `json:"device_id"`
	Hostname        string    `json:"hostname,omitempty"`
	Day             string    `json:"day"`
	Path            string    `json:"path"`
	Kind            string    `json:"kind"`
	Category        string    `json:"category"`
	Count           int       `json:"count"`
	SuppressedCount int       `json:"suppressed_count"`
	Suppressed      string    `json:"suppressed,omitempty"`
	FirstAt         time.Time `json:"first_at"`
	LastAt          time.Time `json:"last_at"`

	// Change detail (0202), from agents that send it; empty otherwise.
	// Matches is the sensitive-data counts as JSON ([] for none).
	SHA256Before    string          `json:"sha256_before,omitempty"`
	SHA256After     string          `json:"sha256_after,omitempty"`
	ModeBefore      string          `json:"mode_before,omitempty"`
	ModeAfter       string          `json:"mode_after,omitempty"`
	Owner           string          `json:"owner,omitempty"`
	Matches         json.RawMessage `json:"matches,omitempty"`
	ReviewState     string          `json:"review_state,omitempty"`
	ReviewedByEmail string          `json:"reviewed_by_email,omitempty"`
	ReviewedAt      *time.Time      `json:"reviewed_at,omitempty"`
}

// FIMReviewCategories are the built-in watch categories whose changes need
// a person to look at them: the files an intruder edits to stay or to
// escalate. A permissions change on any path needs review too.
var FIMReviewCategories = map[string]bool{"hosts": true, "sudoers": true, "ssh": true, "pam": true, "loader": true}

// fimNeedsReview says whether a group is one a person must review.
func fimNeedsReview(g FIMGroup) bool {
	return g.Count > g.SuppressedCount && (g.Kind == "permissions" || FIMReviewCategories[g.Category])
}

// hasDetail reports whether a group carries change detail.
func (g FIMGroup) hasDetail() bool {
	return g.SHA256Before != "" || g.SHA256After != "" || g.ModeBefore != "" || g.ModeAfter != "" ||
		g.Owner != "" || (len(g.Matches) > 0 && string(g.Matches) != "[]" && string(g.Matches) != "null")
}

// fimRetention is how long FIM roll-ups are kept.
const fimRetention = 90

// UpsertFIMGroups records a device's roll-up. A group is cumulative for its
// day, so a re-sent one replaces the stored counts. Returns the days that had
// no unsuppressed change before this report and have one now -- what a
// once-per-device-per-day notice is sent for.
func (db *DB) UpsertFIMGroups(ctx context.Context, tenantID, deviceID uuid.UUID, groups []FIMGroup) ([]string, error) {
	var fresh []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		days := map[string]bool{}
		for _, g := range groups {
			days[g.Day] = true
		}
		before := map[string]bool{}
		for day := range days {
			var had bool
			if err := tx.QueryRow(ctx, `
				select exists (select 1 from fim_changes
				               where tenant_id = $1 and device_id = $2 and day = $3::date and count > suppressed_count)`,
				tenantID, deviceID, day).Scan(&had); err != nil {
				return err
			}
			before[day] = had
		}
		for _, g := range groups {
			var suppressed any
			if g.Suppressed != "" {
				suppressed = g.Suppressed
			}
			matches := g.Matches
			if len(matches) == 0 {
				matches = json.RawMessage("[]")
			}
			review := ""
			if fimNeedsReview(g) {
				review = "needs_review"
			}
			// Detail is replaced only when the report carries some: an older
			// agent's re-sent group leaves what a newer one recorded. A group
			// that needs review stays reviewed unless it changed again.
			if _, err := tx.Exec(ctx, `
				insert into fim_changes (tenant_id, device_id, day, path, kind, category, count,
				                         suppressed_count, suppressed, first_at, last_at, reported_at,
				                         sha256_before, sha256_after, mode_before, mode_after, owner, matches,
				                         review_state)
				values ($1, $2, $3::date, $4, $5, $6, $7, $8, $9, $10, $11, now(),
				        $12, $13, $14, $15, $16, $17, $18)
				on conflict (tenant_id, device_id, day, path, kind) do update
				set category = excluded.category, count = excluded.count,
				    suppressed_count = excluded.suppressed_count, suppressed = excluded.suppressed,
				    first_at = least(fim_changes.first_at, excluded.first_at),
				    last_at = greatest(fim_changes.last_at, excluded.last_at), reported_at = now(),
				    sha256_before = case when $19 then excluded.sha256_before else fim_changes.sha256_before end,
				    sha256_after = case when $19 then excluded.sha256_after else fim_changes.sha256_after end,
				    mode_before = case when $19 then excluded.mode_before else fim_changes.mode_before end,
				    mode_after = case when $19 then excluded.mode_after else fim_changes.mode_after end,
				    owner = case when $19 then excluded.owner else fim_changes.owner end,
				    matches = case when $19 then excluded.matches else fim_changes.matches end,
				    review_state = case
				        when excluded.review_state = 'needs_review'
				             and (fim_changes.review_state <> 'reviewed' or excluded.count > fim_changes.count)
				        then 'needs_review'
				        when excluded.review_state = '' and fim_changes.review_state = 'needs_review' then ''
				        else fim_changes.review_state end`,
				tenantID, deviceID, g.Day, g.Path, g.Kind, g.Category, g.Count,
				g.SuppressedCount, suppressed, g.FirstAt, g.LastAt,
				g.SHA256Before, g.SHA256After, g.ModeBefore, g.ModeAfter, g.Owner, matches, review,
				g.hasDetail()); err != nil {
				return err
			}
		}
		for day := range days {
			if before[day] {
				continue
			}
			var has bool
			if err := tx.QueryRow(ctx, `
				select exists (select 1 from fim_changes
				               where tenant_id = $1 and device_id = $2 and day = $3::date and count > suppressed_count)`,
				tenantID, deviceID, day).Scan(&has); err != nil {
				return err
			}
			if has {
				fresh = append(fresh, day)
			}
		}
		_, err := tx.Exec(ctx, `
			delete from fim_changes where tenant_id = $1 and device_id = $2 and day < current_date - $3::int`,
			tenantID, deviceID, fimRetention)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: fim groups: %w", err)
	}
	return fresh, nil
}

// FIMGroupsSince returns the tenant's FIM roll-up from a day on (one device,
// or all when deviceID is nil), newest day and change first.
func (db *DB) FIMGroupsSince(ctx context.Context, tenantID uuid.UUID, since time.Time, deviceID *uuid.UUID, limit int) ([]FIMGroup, error) {
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	out := []FIMGroup{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select c.device_id, coalesce(d.hostname, ''), to_char(c.day, 'YYYY-MM-DD'), c.path, c.kind,
			       c.category, c.count, c.suppressed_count, coalesce(c.suppressed, ''), c.first_at, c.last_at
			from fim_changes c
			left join devices d on d.tenant_id = c.tenant_id and d.id = c.device_id
			where c.tenant_id = $1 and c.day >= $2::date and ($3::uuid is null or c.device_id = $3)
			order by c.day desc, c.last_at desc
			limit $4`, tenantID, since.UTC().Format("2006-01-02"), deviceID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g FIMGroup
			if err := rows.Scan(&g.DeviceID, &g.Hostname, &g.Day, &g.Path, &g.Kind, &g.Category, &g.Count,
				&g.SuppressedCount, &g.Suppressed, &g.FirstAt, &g.LastAt); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: fim groups since: %w", err)
	}
	return out, nil
}

// --- The ops document ---------------------------------------------------------

// OpsState is everything one device's ops document is built from, read in
// one transaction with the database's own clock, which orders documents.
type OpsState struct {
	Now          time.Time
	OrgName      string
	Capabilities map[string]TenantCapability
	Isolation    *DeviceIsolation
}

// OpsStateFor reads a device's ops state. Expired isolations are closed first.
func (db *DB) OpsStateFor(ctx context.Context, tenantID, deviceID uuid.UUID) (OpsState, error) {
	st := OpsState{Capabilities: map[string]TenantCapability{}}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := expireIsolationsTx(ctx, tx, tenantID, &deviceID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `select now(), name from tenants where id = $1`, tenantID).
			Scan(&st.Now, &st.OrgName); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select capability, enabled, options from tenant_capabilities where tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c TenantCapability
			if err := rows.Scan(&c.Name, &c.Enabled, &c.Options); err != nil {
				rows.Close()
				return err
			}
			st.Capabilities[c.Name] = c
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		i, err := scanIsolation(tx.QueryRow(ctx, `select `+isolationColumns+isolationFrom+`
			where i.tenant_id = $1 and i.device_id = $2 and i.status in ('pending', 'active')`, tenantID, deviceID))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		st.Isolation = &i
		return nil
	})
	if err != nil {
		return OpsState{}, fmt.Errorf("store: ops state: %w", err)
	}
	return st, nil
}

// ReleaseAllIsolations ends every isolation in force in the tenant, from the
// console, and returns the devices that were isolated.
func (db *DB) ReleaseAllIsolations(ctx context.Context, tenantID, by uuid.UUID, reason string) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update device_isolations
			set status = 'released', released_at = now(), released_by = $2, release_reason = $3,
			    release_method = 'console', updated_at = now()
			where tenant_id = $1 and status in ('pending', 'active')
			returning device_id`, tenantID, by, reason)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: release all isolations: %w", err)
	}
	return out, nil
}
