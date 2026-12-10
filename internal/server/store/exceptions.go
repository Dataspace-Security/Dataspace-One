package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Exception grants (0102): an approved, time-boxed exception to one policy on
// one device, from an exception request or an offline code.

// Grant sources.
const (
	ExceptionSourceRequest     = "request"
	ExceptionSourceOfflineCode = "offline_code"
	// ExceptionSourceAppControl is a temporary authorization of a blocked
	// application, made from the app-control console (0570).
	ExceptionSourceAppControl = "app_control"
)

var (
	// ErrExceptionGrantNotFound means no grant by that id is in force in the
	// tenant: it never existed, has expired, or was already revoked.
	ErrExceptionGrantNotFound = errors.New("store: exception not found, expired or already revoked")
	// ErrExceptionLonger means an approver tried to grant a longer time box
	// than the person asked for. Shortening is fine; lengthening is a policy
	// change.
	ErrExceptionLonger = errors.New("store: an exception can be shortened but never lengthened")
	// ErrNotAnException means the request is an approve verdict's, not an
	// exception request.
	ErrNotAnException = errors.New("store: that request is not an exception request")
	// ErrNoExceptionCodeKey means the tenant has never had an offline-code key.
	ErrNoExceptionCodeKey = errors.New("store: no exception code key")
)

// ExceptionGrant is one approved exception.
type ExceptionGrant struct {
	ID         uuid.UUID  `json:"id"`
	DeviceID   uuid.UUID  `json:"device_id"`
	Hostname   string     `json:"hostname,omitempty"`
	PolicyID   uuid.UUID  `json:"policy_id"`
	PolicyName string     `json:"policy_name"`
	Source     string     `json:"source"`
	ApprovalID *uuid.UUID `json:"approval_id,omitempty"`
	CodeSeq    *int64     `json:"code_seq,omitempty"`
	// ActorUser is who the grant covers on the device; empty for anyone.
	ActorUser string `json:"actor_user,omitempty"`
	// Destination is the host it is narrowed to; empty for any.
	Destination string `json:"destination,omitempty"`
	// Channel is the channel it is narrowed to; empty for any. Set on a
	// single-use grant: the channel of the request it was approved for.
	Channel string `json:"channel,omitempty"`
	// Operation is the operation it is narrowed to; empty for any. Set on a
	// single-use grant whose request named one (0242).
	Operation      string     `json:"operation,omitempty"`
	Duration       string     `json:"duration"`
	StartsAt       time.Time  `json:"starts_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	CreatedBy      *uuid.UUID `json:"created_by,omitempty"`
	CreatedByEmail string     `json:"created_by_email,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokedBy      *uuid.UUID `json:"revoked_by,omitempty"`
	RevokedByEmail string     `json:"revoked_by_email,omitempty"`
	RevokeNote     string     `json:"revoke_note,omitempty"`
	// Once is a single-use grant: the device stops honouring it after the
	// first operation it waives (0160).
	Once bool `json:"once,omitempty"`
}

const grantColumns = `g.id, g.device_id, coalesce(d.hostname, ''), g.policy_id, g.policy_name, g.source,
	g.approval_id, g.code_seq, coalesce(g.actor_user, ''), coalesce(g.destination, ''), g.duration,
	g.starts_at, g.expires_at, g.created_by, coalesce(cu.email, ''), g.created_at,
	g.revoked_at, g.revoked_by, coalesce(ru.email, ''), coalesce(g.revoke_note, ''), g.once,
	coalesce(g.channel, ''), coalesce(g.operation, '')`

const grantFrom = `from exception_grants g
	left join devices d on d.tenant_id = g.tenant_id and d.id = g.device_id
	left join users cu on cu.id = g.created_by
	left join users ru on ru.id = g.revoked_by`

func scanGrant(row pgx.Row) (ExceptionGrant, error) {
	var g ExceptionGrant
	err := row.Scan(&g.ID, &g.DeviceID, &g.Hostname, &g.PolicyID, &g.PolicyName, &g.Source,
		&g.ApprovalID, &g.CodeSeq, &g.ActorUser, &g.Destination, &g.Duration,
		&g.StartsAt, &g.ExpiresAt, &g.CreatedBy, &g.CreatedByEmail, &g.CreatedAt,
		&g.RevokedAt, &g.RevokedBy, &g.RevokedByEmail, &g.RevokeNote, &g.Once, &g.Channel, &g.Operation)
	return g, err
}

func getGrantTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (ExceptionGrant, error) {
	return scanGrant(tx.QueryRow(ctx, `select `+grantColumns+` `+grantFrom+`
		where g.tenant_id = $1 and g.id = $2`, tenantID, id))
}

// exceptionDurations orders the time boxes, and says how long each is.
var exceptionDurations = map[string]struct {
	rank int
	d    time.Duration
}{
	"1h": {1, time.Hour},
	"1d": {2, 24 * time.Hour},
	"1w": {3, 7 * 24 * time.Hour},
}

// ExceptionDuration is the length of a time box, and whether it is one.
func ExceptionDuration(d string) (time.Duration, bool) {
	v, ok := exceptionDurations[d]
	return v.d, ok
}

// ApproveExceptionInput is an approver's decision to grant an exception.
type ApproveExceptionInput struct {
	ApprovalID uuid.UUID
	DecidedBy  uuid.UUID
	Note       string
	// Duration is the time box granted: empty for what was asked, or a
	// shorter one. Never longer (ErrExceptionLonger).
	Duration string
	// Narrow limits the grant to the destination the request was about,
	// when it named one.
	Narrow bool
	// Once grants a single use within a day, or within the time box asked
	// for when that is shorter (0160). Duration is then ignored.
	Once bool
}

// ApproveException decides an exception request in favour and creates the
// grant the device will enforce, in one transaction: the decision is never
// recorded without the grant, nor the grant made for an undecided request.
//
// A request that names no policy (filed by an older agent) is approved and
// recorded exactly as before; the returned grant is then nil, because there is
// nothing to grant an exception to.
func (db *DB) ApproveException(ctx context.Context, tenantID uuid.UUID, in ApproveExceptionInput, now time.Time) (ApprovalRequest, *ExceptionGrant, error) {
	var (
		req   ApprovalRequest
		grant *ExceptionGrant
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		req, err = scanApproval(tx.QueryRow(ctx, `
			select `+approvalColumns+`
			`+approvalFrom+`
			where a.tenant_id = $1 and a.id = $2 and a.status = 'pending'
			for update of a`, tenantID, in.ApprovalID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrApprovalNotFound
		}
		if err != nil {
			return err
		}
		if req.Kind != ApprovalKindException {
			return ErrNotAnException
		}
		granted := in.Duration
		if granted == "" {
			granted = req.Duration
		}
		if in.Once {
			// One use within a day, never a longer window than was asked.
			granted = "1d"
			if asked, ok := exceptionDurations[req.Duration]; ok && asked.rank < exceptionDurations["1d"].rank {
				granted = req.Duration
			}
		}
		want, ok := exceptionDurations[granted]
		if !ok {
			return fmt.Errorf("%w: %q is not a time box", ErrExceptionLonger, granted)
		}
		if asked, ok := exceptionDurations[req.Duration]; ok && want.rank > asked.rank {
			return ErrExceptionLonger
		}

		if _, err := tx.Exec(ctx, `
			update approval_requests
			set status = 'approved', decided_at = $3, decided_by = $4, note = $5, granted_duration = $6,
			    granted_once = $7
			where tenant_id = $1 and id = $2`,
			tenantID, req.ID, now, in.DecidedBy, nullable(in.Note), granted, in.Once); err != nil {
			return err
		}
		req.Status, req.DecidedAt, req.DecidedBy, req.Note, req.GrantedDuration, req.GrantedOnce =
			ApprovalApproved, &now, &in.DecidedBy, in.Note, granted, in.Once

		if req.PolicyID != nil {
			destination, channel, operation := "", "", ""
			if in.Narrow {
				destination = req.Destination
			}
			if in.Once {
				// One use of the operation the person asked about: on the
				// channel, to the destination and of the kind (an upload,
				// not a paste on the same channel) the request was filed
				// for -- not the first other operation the policy matches.
				destination, channel, operation = req.Destination, req.Channel, req.Operation
			}
			id := NewID()
			if _, err := tx.Exec(ctx, `
				insert into exception_grants
					(id, tenant_id, device_id, policy_id, policy_name, source, approval_id,
					 actor_user, destination, duration, starts_at, expires_at, created_by, created_at, once,
					 channel, operation)
				values ($1, $2, $3, $4, $5, 'request', $6, $7, $8, $9, $10, $11, $12, $10, $13, $14, $15)`,
				id, tenantID, req.DeviceID, *req.PolicyID, req.PolicyName, req.ID,
				nullable(req.ActorUser), nullable(destination), granted, now, now.Add(exceptionDurations[granted].d), in.DecidedBy, in.Once,
				nullable(channel), nullable(operation)); err != nil {
				return err
			}
			g, err := getGrantTx(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			grant = &g
		}
		return bumpExceptionSeqTx(ctx, tx, tenantID, req.DeviceID)
	})
	if err != nil {
		if errors.Is(err, ErrApprovalNotFound) || errors.Is(err, ErrNotAnException) || errors.Is(err, ErrExceptionLonger) {
			return ApprovalRequest{}, nil, err
		}
		return ApprovalRequest{}, nil, fmt.Errorf("store: approve exception: %w", err)
	}
	return req, grant, nil
}

// RevokeExceptionGrant ends a grant early. Only one still in force: an expired
// or already revoked grant is ErrExceptionGrantNotFound.
func (db *DB) RevokeExceptionGrant(ctx context.Context, tenantID, id, by uuid.UUID, note string) (ExceptionGrant, error) {
	var g ExceptionGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var deviceID uuid.UUID
		err := tx.QueryRow(ctx, `
			update exception_grants
			set revoked_at = now(), revoked_by = $3, revoke_note = $4
			where tenant_id = $1 and id = $2 and revoked_at is null and expires_at > now()
			returning device_id`, tenantID, id, by, nullable(note)).Scan(&deviceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrExceptionGrantNotFound
		}
		if err != nil {
			return err
		}
		if err := bumpExceptionSeqTx(ctx, tx, tenantID, deviceID); err != nil {
			return err
		}
		g, err = getGrantTx(ctx, tx, tenantID, id)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrExceptionGrantNotFound) {
			return ExceptionGrant{}, err
		}
		return ExceptionGrant{}, fmt.Errorf("store: revoke exception: %w", err)
	}
	return g, nil
}

// ListExceptionGrants returns grants still in force, soonest to expire first,
// or, with activeOnly false, every grant made recently, newest first.
func (db *DB) ListExceptionGrants(ctx context.Context, tenantID uuid.UUID, activeOnly bool, limit int) ([]ExceptionGrant, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `select ` + grantColumns + ` ` + grantFrom + `
		where g.tenant_id = $1 and g.revoked_at is null and g.expires_at > now()
		order by g.expires_at
		limit $2`
	if !activeOnly {
		q = `select ` + grantColumns + ` ` + grantFrom + `
			where g.tenant_id = $1
			order by g.created_at desc
			limit $2`
	}
	var out []ExceptionGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, q, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanGrant(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list exceptions: %w", err)
	}
	return out, nil
}

// OfflineCodeGrant is an administrator issuing an offline code.
type OfflineCodeGrant struct {
	DeviceID   uuid.UUID
	PolicyID   uuid.UUID
	PolicyName string
	Duration   string
	ExpiresAt  time.Time
	CreatedBy  uuid.UUID
}

// CreateOfflineCodeGrant records that an offline code was issued and assigns
// it the device's next code sequence number. The code itself is derived by
// the caller from that number and never stored.
func (db *DB) CreateOfflineCodeGrant(ctx context.Context, tenantID uuid.UUID, in OfflineCodeGrant, now time.Time) (ExceptionGrant, error) {
	var g ExceptionGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The state row is the lock that keeps two administrators issuing
		// codes for one device at once from drawing the same number.
		if err := bumpExceptionSeqTx(ctx, tx, tenantID, in.DeviceID); err != nil {
			return err
		}
		var seq int64
		if err := tx.QueryRow(ctx, `
			select coalesce(max(code_seq), 0) + 1 from exception_grants
			where tenant_id = $1 and device_id = $2 and source = 'offline_code'`,
			tenantID, in.DeviceID).Scan(&seq); err != nil {
			return err
		}
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into exception_grants
				(id, tenant_id, device_id, policy_id, policy_name, source, code_seq,
				 duration, starts_at, expires_at, created_by, created_at)
			values ($1, $2, $3, $4, $5, 'offline_code', $6, $7, $8, $9, $10, $8)`,
			id, tenantID, in.DeviceID, in.PolicyID, in.PolicyName, seq,
			in.Duration, now, in.ExpiresAt, in.CreatedBy); err != nil {
			return err
		}
		var err error
		g, err = getGrantTx(ctx, tx, tenantID, id)
		return err
	})
	if err != nil {
		return ExceptionGrant{}, fmt.Errorf("store: record offline exception code: %w", err)
	}
	return g, nil
}

// ExceptionDocument is what goes into one device's signed exceptions
// document, before signing.
type ExceptionDocument struct {
	Seq int64
	// Grants are request grants in force on the device. Offline codes are
	// not delivered online: the code is the grant, and a person who never
	// typed it was not given one.
	Grants []ExceptionGrant
	// RevokedCodes are offline-code grants revoked before they expired.
	RevokedCodes []ExceptionGrant
	// Decisions are the device's exception requests decided in the last
	// week, newest first, with the grant's expiry for an approval.
	Decisions []ExceptionOutcome
}

// ExceptionOutcome is one decided exception request, for the person's notice.
type ExceptionOutcome struct {
	ApprovalID uuid.UUID
	Status     string
	PolicyName string
	Note       string
	DecidedAt  time.Time
	Expires    *time.Time
}

// decisionWindow is how far back a device is told about decisions: long
// enough for a laptop closed over a long weekend to hear its answer.
const decisionWindow = 7 * 24 * time.Hour

// ExceptionSeq returns the device's exceptions document sequence number,
// creating it at 1 on first ask.
func (db *DB) ExceptionSeq(ctx context.Context, tenantID, deviceID uuid.UUID) (int64, error) {
	var seq int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		seq, err = exceptionSeqTx(ctx, tx, tenantID, deviceID)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: exception seq: %w", err)
	}
	return seq, nil
}

func exceptionSeqTx(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID) (int64, error) {
	if _, err := tx.Exec(ctx, `
		insert into device_exception_state (tenant_id, device_id) values ($1, $2)
		on conflict do nothing`, tenantID, deviceID); err != nil {
		return 0, err
	}
	var seq int64
	err := tx.QueryRow(ctx, `select seq from device_exception_state where tenant_id = $1 and device_id = $2`,
		tenantID, deviceID).Scan(&seq)
	return seq, err
}

// bumpExceptionSeqTx moves the device's document on, locking its state row
// for the rest of the transaction.
func bumpExceptionSeqTx(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		insert into device_exception_state (tenant_id, device_id, seq) values ($1, $2, 2)
		on conflict (tenant_id, device_id) do update
			set seq = device_exception_state.seq + 1, updated_at = now()`, tenantID, deviceID)
	return err
}

// ExceptionDocumentFor reads everything one device's exceptions document
// carries, consistently with its sequence number.
func (db *DB) ExceptionDocumentFor(ctx context.Context, tenantID, deviceID uuid.UUID, now time.Time) (ExceptionDocument, error) {
	var doc ExceptionDocument
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if doc.Seq, err = exceptionSeqTx(ctx, tx, tenantID, deviceID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select `+grantColumns+` `+grantFrom+`
			where g.tenant_id = $1 and g.device_id = $2 and g.expires_at > $3
			  and (g.revoked_at is null and g.source in ('request', 'app_control', 'approval')
			       or g.revoked_at is not null and g.source = 'offline_code')
			order by g.expires_at`, tenantID, deviceID, now)
		if err != nil {
			return err
		}
		for rows.Next() {
			g, err := scanGrant(rows)
			if err != nil {
				rows.Close()
				return err
			}
			if g.Source != ExceptionSourceOfflineCode {
				doc.Grants = append(doc.Grants, g)
			} else {
				doc.RevokedCodes = append(doc.RevokedCodes, g)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		// A request its own requester withdrew (0171) is not news to them,
		// and the agent words anything but "approved" as a decline.
		rows, err = tx.Query(ctx, `
			select a.id, a.status, coalesce(g.policy_name, p.name, ''), coalesce(a.note, ''), a.decided_at, g.expires_at
			from approval_requests a
			left join exception_grants g on g.tenant_id = a.tenant_id and g.approval_id = a.id
			left join policies p on p.tenant_id = a.tenant_id and p.id = a.policy_id
			where a.tenant_id = $1 and a.device_id = $2 and a.kind = 'exception'
			  and a.status in ('approved', 'denied') and a.decided_at > $3
			order by a.decided_at desc
			limit 20`, tenantID, deviceID, now.Add(-decisionWindow))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o ExceptionOutcome
			if err := rows.Scan(&o.ApprovalID, &o.Status, &o.PolicyName, &o.Note, &o.DecidedAt, &o.Expires); err != nil {
				return err
			}
			doc.Decisions = append(doc.Decisions, o)
		}
		return rows.Err()
	})
	if err != nil {
		return ExceptionDocument{}, fmt.Errorf("store: exception document: %w", err)
	}
	return doc, nil
}

// ExceptionCodeKey returns the tenant's sealed offline-code key.
func (db *DB) ExceptionCodeKey(ctx context.Context, tenantID uuid.UUID) ([]byte, error) {
	var sealed []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select key_sealed from exception_code_keys where tenant_id = $1`,
			tenantID).Scan(&sealed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoExceptionCodeKey
	}
	if err != nil {
		return nil, fmt.Errorf("store: exception code key: %w", err)
	}
	return sealed, nil
}

// EnsureExceptionCodeKey stores sealed as the tenant's key unless it already
// has one, and returns whichever is stored: two replicas creating the first
// key at once agree on one.
func (db *DB) EnsureExceptionCodeKey(ctx context.Context, tenantID uuid.UUID, sealed []byte) ([]byte, error) {
	var out []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into exception_code_keys (tenant_id, key_sealed) values ($1, $2)
			on conflict (tenant_id) do nothing`, tenantID, sealed); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select key_sealed from exception_code_keys where tenant_id = $1`,
			tenantID).Scan(&out)
	})
	if err != nil {
		return nil, fmt.Errorf("store: ensure exception code key: %w", err)
	}
	return out, nil
}
