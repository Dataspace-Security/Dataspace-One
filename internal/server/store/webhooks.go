package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// WebhookEndpoint is one https receiver a tenant subscribed to notices.
//
// Both sealed secrets are deliberately plain []byte with no JSON tags on the
// struct at all: the API layer defines its own row type, and a secret never
// appears in it. The only time plaintext leaves the server is the one
// response that minted it.
type WebhookEndpoint struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	URL      string

	SecretSealed         []byte
	PreviousSecretSealed []byte
	PreviousValidUntil   *time.Time

	Events  []string
	Enabled bool
	// Failing is the worker's verdict, set once ConsecutiveFailures crosses
	// the threshold the worker passes to RecordWebhookAttempt and cleared by
	// the next success or by resuming the endpoint.
	Failing             bool
	ConsecutiveFailures int

	LastDeliveryAt *time.Time
	LastStatus     *int

	CreatedBy      *uuid.UUID
	CreatedByEmail string
	CreatedAt      time.Time
}

// WebhookDelivery is one notice to one endpoint and everything that has
// happened to it. See 0049_webhooks.sql for how the two timestamps encode
// the scheduler's state.
type WebhookDelivery struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	EndpointID uuid.UUID
	Event      string
	Payload    json.RawMessage

	Attempt    int
	Status     *int
	Error      string
	DurationMS *int

	NextAttemptAt *time.Time
	DeliveredAt   *time.Time
	CreatedAt     time.Time

	// EndpointURL is joined in for the console's list, which names the
	// receiver by host rather than by an id.
	EndpointURL string
}

// WebhookJob is a delivery together with the endpoint it goes to, as the
// worker needs both at once.
type WebhookJob struct {
	Delivery WebhookDelivery
	Endpoint WebhookEndpoint
}

// WebhookAttempt is the outcome of one try, recorded against the delivery
// and rolled up onto the endpoint in the same transaction.
type WebhookAttempt struct {
	DeliveryID uuid.UUID
	EndpointID uuid.UUID
	Attempt    int
	// Status is the receiver's answer; nil when the connection failed.
	Status     *int
	Error      string
	DurationMS int
	// NextAttemptAt is when to try again; nil parks the delivery.
	NextAttemptAt *time.Time
	// DeliveredAt is set on success and clears the schedule.
	DeliveredAt *time.Time
	// FailingAfter is how many consecutive failures flag the endpoint.
	FailingAfter int
}

const webhookEndpointColumns = `e.id, e.tenant_id, e.url, e.secret_sealed, e.previous_secret_sealed,
	e.previous_valid_until, e.events, e.enabled, e.failing, e.consecutive_failures,
	e.last_delivery_at, e.last_status, e.created_by, coalesce(u.email, ''), e.created_at`

const webhookEndpointFrom = ` from webhook_endpoints e
	left join users u on u.tenant_id = e.tenant_id and u.id = e.created_by`

func scanWebhookEndpoint(row pgx.Row) (WebhookEndpoint, error) {
	var e WebhookEndpoint
	err := row.Scan(&e.ID, &e.TenantID, &e.URL, &e.SecretSealed, &e.PreviousSecretSealed,
		&e.PreviousValidUntil, &e.Events, &e.Enabled, &e.Failing, &e.ConsecutiveFailures,
		&e.LastDeliveryAt, &e.LastStatus, &e.CreatedBy, &e.CreatedByEmail, &e.CreatedAt)
	return e, err
}

const webhookDeliveryColumns = `d.id, d.tenant_id, d.endpoint_id, d.event, d.payload, d.attempt,
	d.status, coalesce(d.error, ''), d.duration_ms, d.next_attempt_at, d.delivered_at, d.created_at`

func scanWebhookDelivery(row pgx.Row, withURL bool) (WebhookDelivery, error) {
	var d WebhookDelivery
	dest := []any{&d.ID, &d.TenantID, &d.EndpointID, &d.Event, &d.Payload, &d.Attempt,
		&d.Status, &d.Error, &d.DurationMS, &d.NextAttemptAt, &d.DeliveredAt, &d.CreatedAt}
	if withURL {
		dest = append(dest, &d.EndpointURL)
	}
	err := row.Scan(dest...)
	return d, err
}

// CreateWebhookEndpoint stores a new endpoint with its already-sealed secret.
func (db *DB) CreateWebhookEndpoint(ctx context.Context, e WebhookEndpoint) (WebhookEndpoint, error) {
	e.ID = NewID()
	e.Enabled = true
	err := db.InTenant(ctx, e.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into webhook_endpoints (id, tenant_id, url, secret_sealed, events, created_by)
			values ($1, $2, $3, $4, $5, $6)
			returning created_at`,
			e.ID, e.TenantID, e.URL, e.SecretSealed, e.Events, e.CreatedBy,
		).Scan(&e.CreatedAt)
	})
	if err != nil {
		return WebhookEndpoint{}, fmt.Errorf("store: create webhook endpoint: %w", err)
	}
	return e, nil
}

func (db *DB) ListWebhookEndpoints(ctx context.Context, tenantID uuid.UUID) ([]WebhookEndpoint, error) {
	var out []WebhookEndpoint
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+webhookEndpointColumns+webhookEndpointFrom+` order by e.created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanWebhookEndpoint(rows)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func (db *DB) GetWebhookEndpoint(ctx context.Context, tenantID, id uuid.UUID) (WebhookEndpoint, error) {
	var e WebhookEndpoint
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) (err error) {
		e, err = scanWebhookEndpoint(tx.QueryRow(ctx,
			`select `+webhookEndpointColumns+webhookEndpointFrom+` where e.id = $1`, id))
		return err
	})
	return e, err
}

// SubscribedWebhookEndpoints returns every endpoint subscribed to an event,
// paused ones included: the caller records a skipped delivery for those so
// the console can show what a pause cost.
func (db *DB) SubscribedWebhookEndpoints(ctx context.Context, tenantID uuid.UUID, event string) ([]WebhookEndpoint, error) {
	var out []WebhookEndpoint
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+webhookEndpointColumns+webhookEndpointFrom+`
			where $1 = any(e.events) order by e.created_at`, event)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanWebhookEndpoint(rows)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func (db *DB) DeleteWebhookEndpoint(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from webhook_endpoints where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// SetWebhookEndpointEnabled pauses or resumes. Resuming clears the failure
// state: the operator has presumably fixed the receiver, and the flag
// coming back on its own after three more failures is the honest test.
func (db *DB) SetWebhookEndpointEnabled(ctx context.Context, tenantID, id uuid.UUID, enabled bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update webhook_endpoints
			set enabled = $2,
			    failing = case when $2 then false else failing end,
			    consecutive_failures = case when $2 then 0 else consecutive_failures end
			where id = $1`, id, enabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RotateWebhookSecret installs a new sealed secret and keeps the outgoing one
// valid until `previousValidUntil`.
func (db *DB) RotateWebhookSecret(ctx context.Context, tenantID, id uuid.UUID, sealed []byte, previousValidUntil time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update webhook_endpoints
			set previous_secret_sealed = secret_sealed,
			    previous_valid_until   = $3,
			    secret_sealed          = $2
			where id = $1`, id, sealed, previousValidUntil)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// InsertWebhookDeliveries enqueues notices. Each delivery's NextAttemptAt
// decides whether it is due now or recorded as skipped (nil).
func (db *DB) InsertWebhookDeliveries(ctx context.Context, tenantID uuid.UUID, ds []WebhookDelivery) error {
	if len(ds) == 0 {
		return nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, d := range ds {
			if _, err := tx.Exec(ctx, `
				insert into webhook_deliveries
					(id, tenant_id, endpoint_id, event, payload, error, next_attempt_at)
				values ($1, $2, $3, $4, $5, $6, $7)`,
				d.ID, tenantID, d.EndpointID, d.Event, d.Payload, nullable(d.Error), d.NextAttemptAt,
			); err != nil {
				return fmt.Errorf("store: enqueue webhook delivery: %w", err)
			}
		}
		return nil
	})
}

// ListWebhookDeliveries returns the newest deliveries first, with the
// endpoint's URL joined in.
func (db *DB) ListWebhookDeliveries(ctx context.Context, tenantID uuid.UUID, limit int) ([]WebhookDelivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []WebhookDelivery
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+webhookDeliveryColumns+`, e.url
			from webhook_deliveries d
			join webhook_endpoints e on e.tenant_id = d.tenant_id and e.id = d.endpoint_id
			order by d.created_at desc, d.id desc
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanWebhookDelivery(rows, true)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

func (db *DB) GetWebhookDelivery(ctx context.Context, tenantID, id uuid.UUID) (WebhookDelivery, error) {
	var d WebhookDelivery
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) (err error) {
		d, err = scanWebhookDelivery(tx.QueryRow(ctx, `
			select `+webhookDeliveryColumns+`, e.url
			from webhook_deliveries d
			join webhook_endpoints e on e.tenant_id = d.tenant_id and e.id = d.endpoint_id
			where d.id = $1`, id), true)
		return err
	})
	return d, err
}

// ClaimDueWebhookDeliveries takes up to `limit` deliveries that are due at
// `now`, across every tenant, and pushes each one's next_attempt_at forward
// by `lease` so no other replica picks it up while this one is sending.
//
// System-scoped, like EnabledSIEMDestinations: the worker is one loop over
// the whole deployment. `for update skip locked` is what makes two replicas
// polling at once split the work instead of both taking the same rows.
func (db *DB) ClaimDueWebhookDeliveries(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]WebhookJob, error) {
	if limit <= 0 {
		limit = 50
	}
	var jobs []WebhookJob
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update webhook_deliveries d
			set next_attempt_at = $1::timestamptz + $2::interval
			from (
				select id from webhook_deliveries
				where delivered_at is null and next_attempt_at is not null and next_attempt_at <= $1
				order by next_attempt_at
				limit $3
				for update skip locked
			) due
			where d.id = due.id
			returning `+webhookDeliveryColumns, now, lease.String(), limit)
		if err != nil {
			return err
		}
		var deliveries []WebhookDelivery
		for rows.Next() {
			d, err := scanWebhookDelivery(rows, false)
			if err != nil {
				rows.Close()
				return err
			}
			deliveries = append(deliveries, d)
		}
		err = rows.Err()
		rows.Close()
		if err != nil || len(deliveries) == 0 {
			return err
		}

		endpoints := map[uuid.UUID]WebhookEndpoint{}
		for _, d := range deliveries {
			if _, seen := endpoints[d.EndpointID]; seen {
				continue
			}
			e, err := scanWebhookEndpoint(tx.QueryRow(ctx,
				`select `+webhookEndpointColumns+webhookEndpointFrom+` where e.id = $1`, d.EndpointID))
			if err != nil {
				return fmt.Errorf("endpoint %s: %w", d.EndpointID, err)
			}
			endpoints[d.EndpointID] = e
		}
		for _, d := range deliveries {
			jobs = append(jobs, WebhookJob{Delivery: d, Endpoint: endpoints[d.EndpointID]})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: claim webhook deliveries: %w", err)
	}
	return jobs, nil
}

// ClaimWebhookDelivery takes one specific undelivered delivery for an
// immediate attempt -- the console's Send test and Retry now. pgx.ErrNoRows
// when it does not exist or has already been delivered.
func (db *DB) ClaimWebhookDelivery(ctx context.Context, tenantID, id uuid.UUID, now time.Time, lease time.Duration) (WebhookJob, error) {
	var job WebhookJob
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		d, err := scanWebhookDelivery(tx.QueryRow(ctx, `
			update webhook_deliveries d
			set next_attempt_at = $2::timestamptz + $3::interval
			where d.id = $1 and d.delivered_at is null
			returning `+webhookDeliveryColumns, id, now, lease.String()), false)
		if err != nil {
			return err
		}
		e, err := scanWebhookEndpoint(tx.QueryRow(ctx,
			`select `+webhookEndpointColumns+webhookEndpointFrom+` where e.id = $1`, d.EndpointID))
		if err != nil {
			return err
		}
		job = WebhookJob{Delivery: d, Endpoint: e}
		return nil
	})
	return job, err
}

// RecordWebhookAttempt writes one try's outcome and rolls it up onto the
// endpoint: last delivery, last status, and the consecutive-failure count
// that decides the Failing flag. One transaction, so the endpoint can never
// say "healthy" about a delivery the table says failed.
func (db *DB) RecordWebhookAttempt(ctx context.Context, tenantID uuid.UUID, a WebhookAttempt) error {
	ok := a.DeliveredAt != nil
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update webhook_deliveries
			set attempt = $2, status = $3, error = $4, duration_ms = $5,
			    next_attempt_at = $6, delivered_at = $7
			where id = $1`,
			a.DeliveryID, a.Attempt, a.Status, nullable(clip(a.Error, 500)), a.DurationMS,
			a.NextAttemptAt, a.DeliveredAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		_, err = tx.Exec(ctx, `
			update webhook_endpoints
			set last_delivery_at     = now(),
			    last_status          = $2,
			    consecutive_failures = case when $3 then 0 else consecutive_failures + 1 end,
			    failing              = case when $3 then false else consecutive_failures + 1 >= $4 end
			where id = $1`, a.EndpointID, a.Status, ok, a.FailingAfter)
		return err
	})
}

// SkipWebhookDelivery parks a claimed delivery without an attempt, because
// its endpoint was paused between enqueue and send.
func (db *DB) SkipWebhookDelivery(ctx context.Context, tenantID, id uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update webhook_deliveries
			set next_attempt_at = null, error = $2
			where id = $1 and delivered_at is null`, id, clip(reason, 500))
		return err
	})
}

// RescheduleWebhookDelivery makes a parked or skipped delivery due again at
// `at`, for the console's Retry now. pgx.ErrNoRows if it is already delivered.
func (db *DB) RescheduleWebhookDelivery(ctx context.Context, tenantID, id uuid.UUID, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update webhook_deliveries
			set next_attempt_at = $2
			where id = $1 and delivered_at is null`, id, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
