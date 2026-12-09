package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Self-service portal requests (0551, PRD 40): a person asks, ahead of time,
// for USB access, a DLP exception or software. The requester is always the
// signed-in account; the caller copies it from the session.

// Service request kinds and statuses.
const (
	ServiceRequestUSB       = "usb_access"
	ServiceRequestException = "dlp_exception"
	ServiceRequestSoftware  = "software"

	ServiceRequestPending   = "pending"
	ServiceRequestApproved  = "approved"
	ServiceRequestDenied    = "denied"
	ServiceRequestWithdrawn = "withdrawn"
)

// ValidServiceRequestKind reports whether k is a kind 0551 accepts.
func ValidServiceRequestKind(k string) bool {
	return k == ServiceRequestUSB || k == ServiceRequestException || k == ServiceRequestSoftware
}

// ValidServiceRequestDuration reports whether d is a duration 0551 accepts.
func ValidServiceRequestDuration(d string) bool {
	switch d {
	case "", "1d", "7d", "30d", "permanent":
		return true
	}
	return false
}

// ServiceRequest is one portal request.
type ServiceRequest struct {
	ID             uuid.UUID  `json:"id"`
	Kind           string     `json:"kind"`
	RequesterID    uuid.UUID  `json:"requester_id"`
	RequesterEmail string     `json:"requester_email"`
	Subject        string     `json:"subject"`
	Justification  string     `json:"justification"`
	Duration       string     `json:"duration,omitempty"`
	DeviceID       *uuid.UUID `json:"device_id,omitempty"`
	Hostname       string     `json:"hostname,omitempty"`
	PolicyID       *uuid.UUID `json:"policy_id,omitempty"`
	PolicyName     string     `json:"policy_name,omitempty"`
	SourceRef      string     `json:"source_ref,omitempty"`
	Language       string     `json:"language"`
	Status         string     `json:"status"`
	DecidedBy      *uuid.UUID `json:"decided_by,omitempty"`
	DecidedByEmail string     `json:"decided_by_email,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	DecisionNote   string     `json:"decision_note,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

const serviceRequestCols = `r.id, r.kind, r.requester_id, r.requester_email, r.subject, r.justification, r.duration,
	r.device_id, coalesce(d.hostname, ''), r.policy_id, coalesce(p.name, ''), r.source_ref, r.language, r.status,
	r.decided_by, coalesce(u.email, ''), r.decided_at, coalesce(r.decision_note, ''), r.created_at`

const serviceRequestFrom = ` from self_service_requests r
	left join devices d on d.id = r.device_id
	left join policies p on p.id = r.policy_id
	left join users u on u.id = r.decided_by `

func scanServiceRequest(row pgx.Row) (ServiceRequest, error) {
	var x ServiceRequest
	err := row.Scan(&x.ID, &x.Kind, &x.RequesterID, &x.RequesterEmail, &x.Subject, &x.Justification, &x.Duration,
		&x.DeviceID, &x.Hostname, &x.PolicyID, &x.PolicyName, &x.SourceRef, &x.Language, &x.Status,
		&x.DecidedBy, &x.DecidedByEmail, &x.DecidedAt, &x.DecisionNote, &x.CreatedAt)
	return x, err
}

// Errors from the request workflow.
var (
	ErrServiceRequestNotFound   = errors.New("store: no such request")
	ErrServiceRequestNotPending = errors.New("store: the request is no longer pending")
	ErrServiceRequestSelf       = errors.New("store: nobody decides their own request")
)

// CreateServiceRequest stores a new request. A device or policy id the
// tenant does not have is dropped rather than refused: the deep link that
// carried it may be stale, and the request is still worth filing.
func (db *DB) CreateServiceRequest(ctx context.Context, tenantID uuid.UUID, r ServiceRequest) (ServiceRequest, error) {
	var out ServiceRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if r.DeviceID != nil {
			var ok bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from devices where id = $1)`, *r.DeviceID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				r.DeviceID = nil
			}
		}
		if r.PolicyID != nil {
			var ok bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from policies where id = $1)`, *r.PolicyID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				r.PolicyID = nil
			}
		}
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into self_service_requests (id, tenant_id, kind, requester_id, requester_email, subject,
				justification, duration, device_id, policy_id, source_ref, language)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			id, tenantID, r.Kind, r.RequesterID, r.RequesterEmail, r.Subject, r.Justification, r.Duration,
			r.DeviceID, r.PolicyID, r.SourceRef, r.Language); err != nil {
			return err
		}
		var err error
		out, err = scanServiceRequest(tx.QueryRow(ctx, `select `+serviceRequestCols+serviceRequestFrom+`where r.id = $1`, id))
		return err
	})
	return out, err
}

// ListServiceRequests returns requests, newest first: one person's when
// requester is set, otherwise the queue (filtered by status when given).
func (db *DB) ListServiceRequests(ctx context.Context, tenantID uuid.UUID, requester *uuid.UUID, status string, limit int) ([]ServiceRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []ServiceRequest{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+serviceRequestCols+serviceRequestFrom+`
			where ($1::uuid is null or r.requester_id = $1::uuid) and ($2 = '' or r.status = $2)
			order by r.created_at desc, r.id limit $3`, requester, status, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanServiceRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// WithdrawServiceRequest withdraws a pending request; only its requester may.
func (db *DB) WithdrawServiceRequest(ctx context.Context, tenantID, id, requester uuid.UUID) (ServiceRequest, error) {
	return db.moveServiceRequest(ctx, tenantID, id, func(x ServiceRequest) error {
		if x.RequesterID != requester {
			return ErrServiceRequestNotFound // someone else's: as if it did not exist
		}
		return nil
	}, `update self_service_requests set status = 'withdrawn' where id = $1`)
}

// DecideServiceRequest approves or denies a pending request. The decider is
// never the requester (the schema checks this too).
func (db *DB) DecideServiceRequest(ctx context.Context, tenantID, id, by uuid.UUID, approve bool, note string) (ServiceRequest, error) {
	status := ServiceRequestDenied
	if approve {
		status = ServiceRequestApproved
	}
	return db.moveServiceRequest(ctx, tenantID, id, func(x ServiceRequest) error {
		if x.RequesterID == by {
			return ErrServiceRequestSelf
		}
		return nil
	}, `update self_service_requests set status = $2, decided_by = $3, decided_at = now(), decision_note = nullif($4, '')
		where id = $1`, status, by, clip(note, 1000))
}

func (db *DB) moveServiceRequest(ctx context.Context, tenantID, id uuid.UUID, check func(ServiceRequest) error, q string, args ...any) (ServiceRequest, error) {
	var out ServiceRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		x, err := scanServiceRequest(tx.QueryRow(ctx, `select `+serviceRequestCols+serviceRequestFrom+`where r.id = $1 for update of r`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrServiceRequestNotFound
		}
		if err != nil {
			return err
		}
		if err := check(x); err != nil {
			return err
		}
		if x.Status != ServiceRequestPending {
			return ErrServiceRequestNotPending
		}
		if _, err := tx.Exec(ctx, q, append([]any{id}, args...)...); err != nil {
			return err
		}
		out, err = scanServiceRequest(tx.QueryRow(ctx, `select `+serviceRequestCols+serviceRequestFrom+`where r.id = $1`, id))
		return err
	})
	return out, err
}

// SelfServiceSettings is the portal's workspace settings.
type SelfServiceSettings struct {
	ShowOwnEvents bool `json:"show_own_events"`
}

// GetSelfServiceSettings reads the settings, or the default (events shown).
func (db *DB) GetSelfServiceSettings(ctx context.Context, tenantID uuid.UUID) (SelfServiceSettings, error) {
	s := SelfServiceSettings{ShowOwnEvents: true}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select show_own_events from self_service_settings`).Scan(&s.ShowOwnEvents)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return s, err
}

// PutSelfServiceSettings stores the settings.
func (db *DB) PutSelfServiceSettings(ctx context.Context, tenantID uuid.UUID, s SelfServiceSettings, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into self_service_settings (tenant_id, show_own_events, updated_by, updated_at)
			values ($1, $2, $3, now())
			on conflict (tenant_id) do update set show_own_events = excluded.show_own_events,
				updated_by = excluded.updated_by, updated_at = now()`, tenantID, s.ShowOwnEvents, by)
		return err
	})
}
