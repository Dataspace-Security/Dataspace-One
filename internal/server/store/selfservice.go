package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Employee self-service (docs/screens/my-activity.md, GA17 and GA18): what a
// person may read and do about their OWN activity -- the devices it was
// recorded on, the requests they filed, the policies that noticed it.
//
// Every read and write here is pinned to one actor, the caller's own
// address, compared exactly the way /me/events compares it (EventFilter's
// SelfActor). The actor is a parameter of the store call, never something a
// request can widen: the handlers pass the authenticated principal's email
// and nothing else.

// ApprovalWithdrawn is a request its own requester took back (0171). Not a
// decision anyone reviewed, so not ApprovalDenied.
const ApprovalWithdrawn = "withdrawn"

// ErrRequestNotPending refuses a withdrawal or a note on the caller's own
// request once it has been decided, withdrawn or has lapsed: there is
// nothing left to change. Distinct from ErrApprovalNotFound, which also
// answers for a request that is someone else's -- that one must not tell
// the caller it exists.
var ErrRequestNotPending = errors.New("store: request is no longer pending")

// ErrTooManyRequestDetails caps how many notes one request collects.
var ErrTooManyRequestDetails = errors.New("store: request has too many details")

// MaxRequestDetails is the cap ErrTooManyRequestDetails enforces.
const MaxRequestDetails = 20

// RequestDetail is a note the requester added to their own request after
// filing it. The author is deliberately not part of the wire shape: only
// the requester can add one, and in a workspace that shows pseudonyms an
// author address would undo the pseudonym on the request it sits under.
type RequestDetail struct {
	ID        uuid.UUID `json:"id"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// MyDevice is a device the caller's own activity was recorded on.
type MyDevice struct {
	ID       uuid.UUID `json:"id"`
	Hostname string    `json:"hostname"`
	// LastActivityAt is the newest of the caller's own events or requests on
	// it, inside the window asked for -- not the device's own heartbeat.
	LastActivityAt time.Time `json:"last_activity_at"`
}

// MyDevices lists the devices the actor's own events and requests were
// recorded on since `since`, most recent first. "Your devices" means exactly
// that and nothing more: the product has no record of who owns a machine,
// only of whose activity it reported.
func (db *DB) MyDevices(ctx context.Context, tenantID uuid.UUID, actor string, since time.Time) ([]MyDevice, error) {
	out := []MyDevice{}
	if strings.TrimSpace(actor) == "" {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.id, d.hostname, max(x.at)
			from (
				select device_id, occurred_at as at from events
				where tenant_id = $1 and actor_user = $2 and occurred_at >= $3
				union all
				select device_id, requested_at from approval_requests
				where tenant_id = $1 and actor_user = $2 and requested_at >= $3
			) x
			join devices d on d.tenant_id = $1 and d.id = x.device_id
			group by d.id, d.hostname
			order by max(x.at) desc
			limit 20`, tenantID, actor, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d MyDevice
			if err := rows.Scan(&d.ID, &d.Hostname, &d.LastActivityAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: my devices: %w", err)
	}
	return out, nil
}

// ListMyRequests returns the actor's own requests: every one still pending,
// whatever its age, plus any filed or decided since `since`. Newest first,
// with the decider's address resolved and the requester's own notes
// attached.
func (db *DB) ListMyRequests(ctx context.Context, tenantID uuid.UUID, actor string, since time.Time, limit int) ([]ApprovalRequest, error) {
	out := []ApprovalRequest{}
	if strings.TrimSpace(actor) == "" {
		return out, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+approvalColumns+`, coalesce(u.email, '')
			`+approvalFrom+`
			left join users u on u.id = a.decided_by
			where a.tenant_id = $1 and a.actor_user = $2
			  and (a.status = 'pending' or a.requested_at >= $3 or a.decided_at >= $3)
			order by a.requested_at desc
			limit $4`, tenantID, actor, since, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var email string
			req, err := scanApproval(rows, &email)
			if err != nil {
				return err
			}
			req.DecidedByEmail = email
			out = append(out, req)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list my requests: %w", err)
	}
	if err := db.AttachRequestDetails(ctx, tenantID, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ownPendingRequestTx locks the actor's own request and says whether it is
// still pending. A request that is not the actor's answers exactly as one
// that does not exist.
func ownPendingRequestTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, actor string) (kind string, deviceID uuid.UUID, err error) {
	var status string
	err = tx.QueryRow(ctx, `
		select status, kind, device_id from approval_requests
		where tenant_id = $1 and id = $2 and actor_user = $3
		for update`, tenantID, id, actor).Scan(&status, &kind, &deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", uuid.Nil, ErrApprovalNotFound
	}
	if err != nil {
		return "", uuid.Nil, err
	}
	if status != ApprovalPending {
		return "", uuid.Nil, ErrRequestNotPending
	}
	return kind, deviceID, nil
}

// WithdrawMyRequest takes back the actor's own pending request. by is the
// account withdrawing it, recorded as decided_by so the queue can say who
// did. The device that filed an exception request is told through its
// exceptions document, as for a decision.
func (db *DB) WithdrawMyRequest(ctx context.Context, tenantID, id uuid.UUID, actor string, by uuid.UUID) error {
	if strings.TrimSpace(actor) == "" {
		return ErrApprovalNotFound
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		kind, deviceID, err := ownPendingRequestTx(ctx, tx, tenantID, id, actor)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update approval_requests
			set status = 'withdrawn', decided_at = now(), decided_by = $3
			where tenant_id = $1 and id = $2 and status = 'pending'`,
			tenantID, id, by); err != nil {
			return err
		}
		if kind == ApprovalKindException {
			return bumpExceptionSeqTx(ctx, tx, tenantID, deviceID)
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrApprovalNotFound) && !errors.Is(err, ErrRequestNotPending) {
		return fmt.Errorf("store: withdraw my request: %w", err)
	}
	return err
}

// AddMyRequestDetail appends a note to the actor's own pending request.
func (db *DB) AddMyRequestDetail(ctx context.Context, tenantID, id uuid.UUID, actor string, author uuid.UUID, body string) (RequestDetail, error) {
	d := RequestDetail{ID: NewID(), Body: body}
	if strings.TrimSpace(actor) == "" {
		return RequestDetail{}, ErrApprovalNotFound
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, _, err := ownPendingRequestTx(ctx, tx, tenantID, id, actor); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `
			select count(*) from approval_request_details
			where tenant_id = $1 and approval_id = $2`, tenantID, id).Scan(&n); err != nil {
			return err
		}
		if n >= MaxRequestDetails {
			return ErrTooManyRequestDetails
		}
		return tx.QueryRow(ctx, `
			insert into approval_request_details (id, tenant_id, approval_id, author_id, body)
			values ($1, $2, $3, $4, $5)
			returning created_at`, d.ID, tenantID, id, author, body).Scan(&d.CreatedAt)
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrApprovalNotFound), errors.Is(err, ErrRequestNotPending),
			errors.Is(err, ErrTooManyRequestDetails):
			return RequestDetail{}, err
		}
		return RequestDetail{}, fmt.Errorf("store: add request detail: %w", err)
	}
	return d, nil
}

// AttachRequestDetails fills Details on each request, oldest note first --
// what the approver reads beside the reason. One query for the whole page.
func (db *DB) AttachRequestDetails(ctx context.Context, tenantID uuid.UUID, reqs []ApprovalRequest) error {
	if len(reqs) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(reqs))
	at := make(map[uuid.UUID]int, len(reqs))
	for i, r := range reqs {
		ids[i] = r.ID
		at[r.ID] = i
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select approval_id, id, body, created_at from approval_request_details
			where tenant_id = $1 and approval_id = any($2)
			order by created_at, id`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var approval uuid.UUID
			var d RequestDetail
			if err := rows.Scan(&approval, &d.ID, &d.Body, &d.CreatedAt); err != nil {
				return err
			}
			if i, ok := at[approval]; ok {
				reqs[i].Details = append(reqs[i].Details, d)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("store: attach request details: %w", err)
	}
	return nil
}

// MyPolicyMatches counts the actor's own events since `since` by the policy
// that decided them.
func (db *DB) MyPolicyMatches(ctx context.Context, tenantID uuid.UUID, actor string, since time.Time) (map[uuid.UUID]int, error) {
	out := map[uuid.UUID]int{}
	if strings.TrimSpace(actor) == "" {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select policy_id, count(*) from events
			where tenant_id = $1 and actor_user = $2 and occurred_at >= $3 and policy_id is not null
			group by policy_id`, tenantID, actor, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			out[id] = n
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: my policy matches: %w", err)
	}
	return out, nil
}

// PolicyExplanation is what an administrator wrote, for the people a policy
// affects, about why it exists (0172).
type PolicyExplanation struct {
	PolicyID       uuid.UUID  `json:"policy_id"`
	Body           string     `json:"body"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	UpdatedByEmail string     `json:"updated_by_email,omitempty"`
}

// PolicyExplanations returns every policy's explanation, keyed by policy.
func (db *DB) PolicyExplanations(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]PolicyExplanation, error) {
	out := map[uuid.UUID]PolicyExplanation{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select e.policy_id, e.body, e.updated_at, coalesce(u.email, '')
			from policy_employee_explanations e
			left join users u on u.id = e.updated_by
			where e.tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e PolicyExplanation
			var at time.Time
			if err := rows.Scan(&e.PolicyID, &e.Body, &at, &e.UpdatedByEmail); err != nil {
				return err
			}
			e.UpdatedAt = &at
			out[e.PolicyID] = e
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: policy explanations: %w", err)
	}
	return out, nil
}

// SetPolicyExplanation stores a policy's explanation; an empty body removes
// it. The caller checks the policy exists in the tenant first; the
// composite foreign key refuses one that does not.
func (db *DB) SetPolicyExplanation(ctx context.Context, tenantID, policyID uuid.UUID, body string, by uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if body == "" {
			_, err := tx.Exec(ctx, `
				delete from policy_employee_explanations where tenant_id = $1 and policy_id = $2`,
				tenantID, policyID)
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into policy_employee_explanations (tenant_id, policy_id, body, updated_by, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id, policy_id) do update
			set body = excluded.body, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, policyID, body, by)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set policy explanation: %w", err)
	}
	return nil
}

// NoticeTranslation is the employee notice in one other language, as an
// administrator wrote it (0172).
type NoticeTranslation struct {
	Lang           string     `json:"lang"`
	Body           string     `json:"body"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	UpdatedByEmail string     `json:"updated_by_email,omitempty"`
}

// NoticeTranslations lists the tenant's translations, by language code.
func (db *DB) NoticeTranslations(ctx context.Context, tenantID uuid.UUID) ([]NoticeTranslation, error) {
	out := []NoticeTranslation{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select n.lang, n.body, n.updated_at, coalesce(u.email, '')
			from tenant_notice_translations n
			left join users u on u.id = n.updated_by
			where n.tenant_id = $1
			order by n.lang`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t NoticeTranslation
			var at time.Time
			if err := rows.Scan(&t.Lang, &t.Body, &at, &t.UpdatedByEmail); err != nil {
				return err
			}
			t.UpdatedAt = &at
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: notice translations: %w", err)
	}
	return out, nil
}

// SetNoticeTranslation stores one language's text; an empty body removes it.
func (db *DB) SetNoticeTranslation(ctx context.Context, tenantID uuid.UUID, lang, body string, by uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if body == "" {
			_, err := tx.Exec(ctx, `
				delete from tenant_notice_translations where tenant_id = $1 and lang = $2`, tenantID, lang)
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into tenant_notice_translations (tenant_id, lang, body, updated_by, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id, lang) do update
			set body = excluded.body, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, lang, body, by)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set notice translation: %w", err)
	}
	return nil
}
