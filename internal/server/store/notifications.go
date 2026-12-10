package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Notifications: personal preferences, quiet hours, the per-person feed the
// bell reads, and tenant-wide routes. See 0051_notifications.sql for the
// schema and internal/server/notify for the fan-out that writes here.

// NotificationPreference is one person's setting for one event kind.
type NotificationPreference struct {
	UserID  uuid.UUID
	Kind    string
	Email   bool
	Push    bool
	SlackDM bool
	Timing  string // instant | hourly | daily
}

// NotificationPreferences reads the rows a person has saved. Kinds with no
// row are absent, not defaulted: the defaults live in internal/server/notify
// next to the event catalogue, so the store does not need to know them.
func (db *DB) NotificationPreferences(ctx context.Context, tenantID, userID uuid.UUID) ([]NotificationPreference, error) {
	var out []NotificationPreference
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select user_id, kind, email, push, slack_dm, timing
			from notification_preferences
			where user_id = $1
			order by kind`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p NotificationPreference
			if err := rows.Scan(&p.UserID, &p.Kind, &p.Email, &p.Push, &p.SlackDM, &p.Timing); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: notification preferences: %w", err)
	}
	return out, nil
}

// SetNotificationPreferences upserts each given row for one person. A kind
// not in the list is left as it was -- a console form that only changed one
// row sends one row.
func (db *DB) SetNotificationPreferences(ctx context.Context, tenantID, userID uuid.UUID, prefs []NotificationPreference) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, p := range prefs {
			if _, err := tx.Exec(ctx, `
				insert into notification_preferences
					(id, tenant_id, user_id, kind, email, push, slack_dm, timing, updated_at)
				values ($1, $2, $3, $4, $5, $6, $7, $8, now())
				on conflict (tenant_id, user_id, kind) do update
				set email = excluded.email, push = excluded.push, slack_dm = excluded.slack_dm,
				    timing = excluded.timing, updated_at = now()`,
				NewID(), tenantID, userID, p.Kind, p.Email, p.Push, p.SlackDM, p.Timing); err != nil {
				return fmt.Errorf("store: set notification preference %s: %w", p.Kind, err)
			}
		}
		return nil
	})
}

// QuietHours is one person's nightly window. Minutes since local midnight in
// Timezone; FromMinute > ToMinute is an overnight window.
type QuietHours struct {
	Enabled          bool
	FromMinute       int
	ToMinute         int
	Timezone         string
	CriticalOverride bool
}

// QuietHoursFor reads a person's quiet hours. The bool reports whether a row
// exists at all, so the caller can offer a sensible default (the tenant's
// own working-hours timezone) rather than a stored one.
func (db *DB) QuietHoursFor(ctx context.Context, tenantID, userID uuid.UUID) (QuietHours, bool, error) {
	var q QuietHours
	found := true
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select enabled, from_minute, to_minute, timezone, critical_override
			from notification_quiet_hours
			where user_id = $1`, userID,
		).Scan(&q.Enabled, &q.FromMinute, &q.ToMinute, &q.Timezone, &q.CriticalOverride)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return QuietHours{}, false, nil
	}
	if err != nil {
		return QuietHours{}, false, fmt.Errorf("store: quiet hours: %w", err)
	}
	return q, found, nil
}

// SetQuietHours records a person's quiet hours.
func (db *DB) SetQuietHours(ctx context.Context, tenantID, userID uuid.UUID, q QuietHours) error {
	if q.FromMinute < 0 || q.FromMinute > 1439 || q.ToMinute < 0 || q.ToMinute > 1439 {
		return fmt.Errorf("store: quiet hours are minutes within a day")
	}
	if _, err := time.LoadLocation(q.Timezone); err != nil {
		return fmt.Errorf("store: unknown timezone %q", q.Timezone)
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into notification_quiet_hours
				(id, tenant_id, user_id, enabled, from_minute, to_minute, timezone, critical_override, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, now())
			on conflict (tenant_id, user_id) do update
			set enabled = excluded.enabled, from_minute = excluded.from_minute,
			    to_minute = excluded.to_minute, timezone = excluded.timezone,
			    critical_override = excluded.critical_override, updated_at = now()`,
			NewID(), tenantID, userID, q.Enabled, q.FromMinute, q.ToMinute, q.Timezone, q.CriticalOverride)
		return err
	})
}

// NotificationRecipient is one person the fan-out considers for a
// tenant-wide event: their address, the preference they saved for the kind
// (HasPreference false when they never did), and their quiet hours
// (HasQuietHours false when they never set any).
type NotificationRecipient struct {
	UserID uuid.UUID
	Email  string
	// Role is the account's built-in role. The fan-out sends a
	// workspace-wide notice to console roles only (notify.Definition.Roles);
	// an employee-role account hears only what is addressed to it by name.
	Role          string
	HasPreference bool
	Preference    NotificationPreference
	HasQuietHours bool
	QuietHours    QuietHours
}

// NotificationRecipients lists every active human user of a tenant with
// what they saved for one event kind. The caller applies the defaults.
//
// Service accounts and disabled accounts are excluded for the reason
// ListUsers already gives: neither is a person who reads email.
func (db *DB) NotificationRecipients(ctx context.Context, tenantID uuid.UUID, kind string) ([]NotificationRecipient, error) {
	var out []NotificationRecipient
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select u.id, u.email, u.role,
			       p.email, p.push, p.slack_dm, p.timing,
			       q.enabled, q.from_minute, q.to_minute, q.timezone, q.critical_override
			from users u
			left join notification_preferences p
			  on p.tenant_id = u.tenant_id and p.user_id = u.id and p.kind = $1
			left join notification_quiet_hours q
			  on q.tenant_id = u.tenant_id and q.user_id = u.id
			where not u.disabled and not u.is_service_account
			order by u.email`, kind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				r                     NotificationRecipient
				pEmail, pPush, pSlack *bool
				pTiming, qTZ          *string
				qEnabled, qCrit       *bool
				qFrom, qTo            *int
			)
			if err := rows.Scan(&r.UserID, &r.Email, &r.Role, &pEmail, &pPush, &pSlack, &pTiming,
				&qEnabled, &qFrom, &qTo, &qTZ, &qCrit); err != nil {
				return err
			}
			if pTiming != nil {
				r.HasPreference = true
				r.Preference = NotificationPreference{
					UserID: r.UserID, Kind: kind, Email: *pEmail, Push: *pPush, SlackDM: *pSlack, Timing: *pTiming,
				}
			}
			if qTZ != nil {
				r.HasQuietHours = true
				r.QuietHours = QuietHours{
					Enabled: *qEnabled, FromMinute: *qFrom, ToMinute: *qTo, Timezone: *qTZ, CriticalOverride: *qCrit,
				}
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: notification recipients: %w", err)
	}
	return out, nil
}

// Notification is one row of a person's feed.
type Notification struct {
	ID        uuid.UUID
	TenantID  uuid.UUID
	UserID    uuid.UUID
	Kind      string
	Title     string
	Body      string
	Link      string
	CreatedAt time.Time
	ReadAt    *time.Time

	// Email delivery state; see the column comments in 0051_notifications.sql.
	EmailTiming string
	EmailAfter  time.Time
	EmailedAt   *time.Time

	// KindClass classifies the notification as 'condition' or 'event'.
	// Condition alerts auto-close; event alerts need acknowledgement.
	KindClass string
	// AcknowledgedAt and AcknowledgedBy track event acknowledgement.
	AcknowledgedAt *time.Time
	AcknowledgedBy *uuid.UUID
}

// InsertNotifications writes one row per recipient and fills in each id.
// One transaction: an event either reaches everyone's feed or nobody's.
func (db *DB) InsertNotifications(ctx context.Context, tenantID uuid.UUID, rows []Notification) error {
	if len(rows) == 0 {
		return nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for i := range rows {
			n := &rows[i]
			if n.ID == uuid.Nil {
				n.ID = NewID()
			}
			n.TenantID = tenantID
			if n.EmailTiming == "" {
				n.EmailTiming = "none"
			}
			if n.EmailAfter.IsZero() {
				n.EmailAfter = n.CreatedAt
			}
			if n.KindClass == "" {
				n.KindClass = "event"
			}
			if _, err := tx.Exec(ctx, `
				insert into notifications
					(id, tenant_id, user_id, kind, title, body, link, created_at,
					 email_timing, email_after, emailed_at, kind_class,
					 acknowledged_at, acknowledged_by)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
				n.ID, tenantID, n.UserID, n.Kind, n.Title, n.Body, n.Link, n.CreatedAt,
				n.EmailTiming, n.EmailAfter, n.EmailedAt, n.KindClass,
				n.AcknowledgedAt, n.AcknowledgedBy); err != nil {
				return fmt.Errorf("store: insert notification: %w", err)
			}
		}
		return nil
	})
}

// ListNotifications reads a person's feed, newest first, and counts how
// many are unread regardless of the limit -- the badge wants the total,
// the dropdown wants the page.
func (db *DB) ListNotifications(ctx context.Context, tenantID, userID uuid.UUID, unreadOnly bool, limit int) ([]Notification, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var (
		out    []Notification
		unread int
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select count(*) from notifications
			where user_id = $1 and read_at is null`, userID).Scan(&unread); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select id, tenant_id, user_id, kind, title, body, link, created_at, read_at,
			       email_timing, email_after, emailed_at, kind_class,
			       acknowledged_at, acknowledged_by
			from notifications
			where user_id = $1 and ($2 = false or read_at is null)
			order by created_at desc, id desc
			limit $3`, userID, unreadOnly, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n Notification
			if err := rows.Scan(&n.ID, &n.TenantID, &n.UserID, &n.Kind, &n.Title, &n.Body, &n.Link,
				&n.CreatedAt, &n.ReadAt, &n.EmailTiming, &n.EmailAfter, &n.EmailedAt,
				&n.KindClass, &n.AcknowledgedAt, &n.AcknowledgedBy); err != nil {
				return err
			}
			out = append(out, n)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: list notifications: %w", err)
	}
	return out, unread, nil
}

// MarkNotificationsRead marks the given ids -- or, with all set, every
// unread row -- read for one person and returns the ids it touched, so a
// "Mark all read" can be undone exactly (Notifications N4). Scoped to
// user_id as well as tenant: an id guessed from someone else's feed affects
// nothing.
func (db *DB) MarkNotificationsRead(ctx context.Context, tenantID, userID uuid.UUID, ids []uuid.UUID, all bool, now time.Time) ([]uuid.UUID, error) {
	out := []uuid.UUID{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var (
			rows pgx.Rows
			err  error
		)
		if all {
			rows, err = tx.Query(ctx, `
				update notifications set read_at = $2
				where user_id = $1 and read_at is null
				returning id`, userID, now)
		} else {
			rows, err = tx.Query(ctx, `
				update notifications set read_at = $3
				where user_id = $1 and read_at is null and id = any($2)
				returning id`, userID, ids, now)
		}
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
		return nil, fmt.Errorf("store: mark notifications read: %w", err)
	}
	return out, nil
}

// MarkNotificationsUnread puts the given ids back to unread for one person
// (the row's own "Mark unread", and undoing "Mark all read"). Same scoping
// as MarkNotificationsRead; returns how many it touched.
func (db *DB) MarkNotificationsUnread(ctx context.Context, tenantID, userID uuid.UUID, ids []uuid.UUID) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update notifications set read_at = null
			where user_id = $1 and read_at is not null and id = any($2)`, userID, ids)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: mark notifications unread: %w", err)
	}
	return n, nil
}

// PendingNotificationEmail is one feed row still owed an email, with the
// address to send it to.
type PendingNotificationEmail struct {
	Notification
	UserEmail string
}

// PendingNotificationEmails lists every row whose email may now go, oldest
// first, across every tenant. System-scoped, the same reasoning
// EscalateOverdueIncidents gives: the digest tick has no tenant of its own.
// Grouping into digests is the caller's job -- it needs the whole backlog
// per person to decide whether an hourly batch is due yet.
func (db *DB) PendingNotificationEmails(ctx context.Context, now time.Time) ([]PendingNotificationEmail, error) {
	var out []PendingNotificationEmail
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select n.id, n.tenant_id, n.user_id, n.kind, n.title, n.body, n.link, n.created_at, n.read_at,
			       n.email_timing, n.email_after, n.emailed_at, n.kind_class,
			       n.acknowledged_at, n.acknowledged_by, u.email
			from notifications n
			join users u on u.tenant_id = n.tenant_id and u.id = n.user_id
			where n.emailed_at is null and n.email_timing <> 'none' and n.email_after <= $1
			  and not u.disabled
			order by n.tenant_id, n.user_id, n.created_at`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PendingNotificationEmail
			if err := rows.Scan(&p.ID, &p.TenantID, &p.UserID, &p.Kind, &p.Title, &p.Body, &p.Link,
				&p.CreatedAt, &p.ReadAt, &p.EmailTiming, &p.EmailAfter, &p.EmailedAt,
				&p.KindClass, &p.AcknowledgedAt, &p.AcknowledgedBy, &p.UserEmail); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: pending notification emails: %w", err)
	}
	return out, nil
}

// MarkNotificationsEmailed records that the given rows went out.
func (db *DB) MarkNotificationsEmailed(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update notifications set emailed_at = $2
			where id = any($1) and emailed_at is null`, ids, now)
		return err
	})
}

// AcknowledgeNotification marks an event notification as acknowledged by a
// user. Condition alerts cannot be acknowledged; the function returns
// ErrNoRows when the row is a condition or does not belong to the caller.
func (db *DB) AcknowledgeNotification(ctx context.Context, tenantID, userID, notificationID uuid.UUID, by uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update notifications
			set acknowledged_at = $5, acknowledged_by = $6
			where id = $1 and tenant_id = $2 and user_id = $3
			  and kind_class = 'event' and acknowledged_at is null`,
			notificationID, tenantID, userID, by, now)
		if err != nil {
			return fmt.Errorf("store: acknowledge notification: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// CloseConditionNotifications closes all open condition notifications of the
// given kinds for a device or user. Used by the patch system when a condition
// clears (e.g., a device that was lost comes back online).
func (db *DB) CloseConditionNotifications(ctx context.Context, tenantID uuid.UUID, kinds []string, userID, deviceRef uuid.UUID, now time.Time) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update notifications
			set read_at = $5
			where tenant_id = $1 and kind = any($2) and kind_class = 'condition'
			  and read_at is null
			  and ($3::uuid is null or user_id = $3)`,
			tenantID, kinds, userID, deviceRef, now)
		if err != nil {
			return fmt.Errorf("store: close condition notifications: %w", err)
		}
		n = tag.RowsAffected()
		return nil
	})
	return n, err
}

// --- Notification deliveries --------------------------------------------------

// NotificationDelivery is one delivery attempt.
type NotificationDelivery struct {
	ID             uuid.UUID  `json:"id"`
	TenantID       uuid.UUID  `json:"-"`
	NotificationID *uuid.UUID `json:"notification_id,omitempty"`
	Channel        string     `json:"channel"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	Error          string     `json:"error,omitempty"`
	SentAt         time.Time  `json:"sent_at"`
	DeliveredAt    *time.Time `json:"delivered_at,omitempty"`
}

// ListNotificationDeliveries returns recent deliveries for a tenant.
func (db *DB) ListNotificationDeliveries(ctx context.Context, tenantID uuid.UUID, notificationID *uuid.UUID, limit int) ([]NotificationDelivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []NotificationDelivery
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var rows pgx.Rows
		var err error
		if notificationID != nil {
			rows, err = tx.Query(ctx, `
				select id, tenant_id, notification_id, channel, status, attempts,
				       coalesce(error, ''), sent_at, delivered_at
				from notification_deliveries
				where tenant_id = $1 and notification_id = $2
				order by sent_at desc
				limit $3`, tenantID, *notificationID, limit)
		} else {
			rows, err = tx.Query(ctx, `
				select id, tenant_id, notification_id, channel, status, attempts,
				       coalesce(error, ''), sent_at, delivered_at
				from notification_deliveries
				where tenant_id = $1
				order by sent_at desc
				limit $2`, tenantID, limit)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d NotificationDelivery
			if err := rows.Scan(&d.ID, &d.TenantID, &d.NotificationID, &d.Channel, &d.Status,
				&d.Attempts, &d.Error, &d.SentAt, &d.DeliveredAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list notification deliveries: %w", err)
	}
	return out, nil
}

// RecordNotificationDelivery records a single delivery attempt.
func (db *DB) RecordNotificationDelivery(ctx context.Context, tenantID uuid.UUID, d NotificationDelivery) (NotificationDelivery, error) {
	d.ID = NewID()
	if d.TenantID == uuid.Nil {
		d.TenantID = tenantID
	}
	var out NotificationDelivery
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanNotificationDelivery(tx.QueryRow(ctx, `
			insert into notification_deliveries
				(id, tenant_id, notification_id, channel, status, attempts, error, sent_at, delivered_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			returning id, tenant_id, notification_id, channel, status, attempts,
			          coalesce(error, ''), sent_at, delivered_at`,
			d.ID, d.TenantID, d.NotificationID, d.Channel, d.Status,
			d.Attempts, d.Error, d.SentAt, d.DeliveredAt))
		return err
	})
	if err != nil {
		return NotificationDelivery{}, fmt.Errorf("store: record notification delivery: %w", err)
	}
	return out, nil
}

// RetryingNotificationDeliveries lists deliveries that need retry.
func (db *DB) RetryingNotificationDeliveries(ctx context.Context, now time.Time, maxAttempts int) ([]NotificationDelivery, error) {
	var out []NotificationDelivery
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, notification_id, channel, status, attempts,
			       coalesce(error, ''), sent_at, delivered_at
			from notification_deliveries
			where status = 'retrying' and attempts < $1 and sent_at <= $2
			order by sent_at asc
			limit 100`, maxAttempts, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d NotificationDelivery
			if err := rows.Scan(&d.ID, &d.TenantID, &d.NotificationID, &d.Channel, &d.Status,
				&d.Attempts, &d.Error, &d.SentAt, &d.DeliveredAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: retrying notification deliveries: %w", err)
	}
	return out, nil
}

// UpdateNotificationDeliveryStatus updates the status and error of a delivery.
func (db *DB) UpdateNotificationDeliveryStatus(ctx context.Context, tenantID, id uuid.UUID, status string, errorMsg string, attempts int, deliveredAt *time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update notification_deliveries
			set status = $2, error = $3, attempts = $4, delivered_at = $5
			where id = $1`, id, status, errorMsg, attempts, deliveredAt)
		return err
	})
}

// scanNotificationDelivery scans one row into NotificationDelivery.
func scanNotificationDelivery(row pgx.Row) (NotificationDelivery, error) {
	var d NotificationDelivery
	err := row.Scan(&d.ID, &d.TenantID, &d.NotificationID, &d.Channel, &d.Status,
		&d.Attempts, &d.Error, &d.SentAt, &d.DeliveredAt)
	return d, err
}

// --- Workspace routing ------------------------------------------------------

// NotificationRoute is a tenant-wide destination; see the kind column's
// comment in 0051_notifications.sql for what Destination means per kind.
type NotificationRoute struct {
	ID           uuid.UUID
	TenantID     uuid.UUID
	Kind         string
	Destination  string
	SecretSealed []byte
	Events       []string
	Enabled      bool

	Failing        bool
	LastDeliveryAt *time.Time
	LastError      string
	LastErrorAt    *time.Time

	CreatedAt time.Time
	CreatedBy *uuid.UUID
}

const notificationRouteColumns = `
	id, tenant_id, kind, destination, secret_sealed, events, enabled,
	failing, last_delivery_at, coalesce(last_error, ''), last_error_at, created_at, created_by`

func scanNotificationRoute(row pgx.Row) (NotificationRoute, error) {
	var r NotificationRoute
	err := row.Scan(&r.ID, &r.TenantID, &r.Kind, &r.Destination, &r.SecretSealed, &r.Events, &r.Enabled,
		&r.Failing, &r.LastDeliveryAt, &r.LastError, &r.LastErrorAt, &r.CreatedAt, &r.CreatedBy)
	return r, err
}

// CreateNotificationRoute adds a route and returns it as stored.
func (db *DB) CreateNotificationRoute(ctx context.Context, r NotificationRoute, by *uuid.UUID) (NotificationRoute, error) {
	r.ID = NewID()
	if r.Events == nil {
		r.Events = []string{}
	}
	var out NotificationRoute
	err := db.InTenant(ctx, r.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanNotificationRoute(tx.QueryRow(ctx, `
			insert into notification_routes
				(id, tenant_id, kind, destination, secret_sealed, events, enabled, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			returning `+notificationRouteColumns,
			r.ID, r.TenantID, r.Kind, r.Destination, r.SecretSealed, r.Events, r.Enabled, by))
		return err
	})
	if err != nil {
		return NotificationRoute{}, fmt.Errorf("store: create notification route: %w", err)
	}
	return out, nil
}

// ListNotificationRoutes lists a tenant's routes, oldest first -- the order
// an admin added them, which is the order they remember them in.
func (db *DB) ListNotificationRoutes(ctx context.Context, tenantID uuid.UUID) ([]NotificationRoute, error) {
	var out []NotificationRoute
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+notificationRouteColumns+`
			from notification_routes
			order by created_at, id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanNotificationRoute(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list notification routes: %w", err)
	}
	return out, nil
}

// GetNotificationRoute reads one route. Another tenant's id is
// pgx.ErrNoRows, the same as a missing one.
func (db *DB) GetNotificationRoute(ctx context.Context, tenantID, id uuid.UUID) (NotificationRoute, error) {
	var out NotificationRoute
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanNotificationRoute(tx.QueryRow(ctx, `
			select `+notificationRouteColumns+`
			from notification_routes where id = $1`, id))
		return err
	})
	return out, err
}

// SetNotificationRouteEvents replaces the events a route listens for.
// Destination, secret and pause state stay as they are.
func (db *DB) SetNotificationRouteEvents(ctx context.Context, tenantID, id uuid.UUID, events []string) (NotificationRoute, error) {
	if events == nil {
		events = []string{}
	}
	var out NotificationRoute
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanNotificationRoute(tx.QueryRow(ctx, `
			update notification_routes set events = $2 where id = $1
			returning `+notificationRouteColumns, id, events))
		return err
	})
	if err != nil {
		return NotificationRoute{}, fmt.Errorf("store: set notification route events: %w", err)
	}
	return out, nil
}

// SetNotificationRouteEnabled pauses or resumes a route. Resuming also
// clears failing: the admin has presumably fixed what broke, and the next
// delivery sets it again if not.
func (db *DB) SetNotificationRouteEnabled(ctx context.Context, tenantID, id uuid.UUID, enabled bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update notification_routes
			set enabled = $2, failing = case when $2 then false else failing end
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

// DeleteNotificationRoute removes a route.
func (db *DB) DeleteNotificationRoute(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from notification_routes where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RecordNotificationRouteSuccess and RecordNotificationRouteFailure keep
// the health columns, the same way RecordTicketingSuccess/Failure do.
func (db *DB) RecordNotificationRouteSuccess(ctx context.Context, tenantID, id uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update notification_routes
			set failing = false, last_delivery_at = $2, last_error = null
			where id = $1`, id, now)
		return err
	})
}

func (db *DB) RecordNotificationRouteFailure(ctx context.Context, tenantID, id uuid.UUID, reason string, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update notification_routes
			set failing = true, last_error = $2, last_error_at = $3
			where id = $1`, id, clip(reason, 500), now)
		return err
	})
}

// --- What the fan-out needs to describe an event ----------------------------

// DeviceHostname answers "which device" for a notification without
// listing the fleet. Empty, not an error, for an unknown id.
func (db *DB) DeviceHostname(ctx context.Context, tenantID, deviceID uuid.UUID) string {
	var host string
	_ = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select coalesce(hostname, '') from devices where id = $1`, deviceID).Scan(&host)
	})
	return host
}

// WeeklySummaryTenant is one tenant the weekly tick considers, with the
// timezone its "Monday 08:00" is read in -- the working-hours timezone,
// the only one a tenant has -- and when its last summary went out.
type WeeklySummaryTenant struct {
	ID       uuid.UUID
	Timezone string
	// SummarySentAt is nil for a tenant that has never had one. See
	// 0058_weekly_summary_mark.sql for why this is a tenant column rather
	// than a lookup in notifications.
	SummarySentAt *time.Time
}

// TenantsForWeeklySummary lists every live tenant. System-scoped: the tick
// has no tenant of its own.
func (db *DB) TenantsForWeeklySummary(ctx context.Context) ([]WeeklySummaryTenant, error) {
	var out []WeeklySummaryTenant
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, work_timezone, weekly_summary_sent_at
			from tenants where deleted_at is null order by created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t WeeklySummaryTenant
			if err := rows.Scan(&t.ID, &t.Timezone, &t.SummarySentAt); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: tenants for weekly summary: %w", err)
	}
	return out, nil
}

// ClaimWeeklySummary marks the tenant's summary as sent at now, provided
// none has gone out since `due` (this week's Monday 08:00), and reports
// whether this caller won the mark. One guarded UPDATE, so replicas
// racing on the same tick emit once between them -- the same shape as
// claiming a webhook delivery. System-scoped because the tick has no
// tenant context of its own.
func (db *DB) ClaimWeeklySummary(ctx context.Context, tenantID uuid.UUID, due, now time.Time) (bool, error) {
	var claimed bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update tenants set weekly_summary_sent_at = $3
			where id = $1 and deleted_at is null
			  and (weekly_summary_sent_at is null or weekly_summary_sent_at < $2)`,
			tenantID, due, now)
		if err != nil {
			return err
		}
		claimed = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: claim weekly summary: %w", err)
	}
	return claimed, nil
}

// IncidentWeekCounts are the numbers a weekly summary carries: counts and
// nothing else, by design.
type IncidentWeekCounts struct {
	Opened   int
	Critical int
	Resolved int
	OpenNow  int
}

// IncidentWeekCountsSince counts incidents for a summary.
func (db *DB) IncidentWeekCountsSince(ctx context.Context, tenantID uuid.UUID, since time.Time) (IncidentWeekCounts, error) {
	var c IncidentWeekCounts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) filter (where first_seen >= $1),
			       count(*) filter (where first_seen >= $1 and risk_score >= 80),
			       count(*) filter (where resolved_at >= $1),
			       count(*) filter (where status not in ('resolved', 'closed'))
			from incidents`, since).Scan(&c.Opened, &c.Critical, &c.Resolved, &c.OpenNow)
	})
	if err != nil {
		return IncidentWeekCounts{}, fmt.Errorf("store: incident week counts: %w", err)
	}
	return c, nil
}
