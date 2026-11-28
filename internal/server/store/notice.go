package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// NoticeSettings is the tenant's employee transparency notice ("What DSS ONE
// records on this device"), served without a console account at
// /notice/<slug> once Published. No row is the default: not published.
type NoticeSettings struct {
	Published bool `json:"published"`
	// ContactEmail is whom employees write to with a question or a request
	// about their data. Empty means the notice says "your IT or security
	// team" instead of naming an address.
	ContactEmail string `json:"contact_email"`
	// ExtraText is the tenant's own short paragraph, shown under the shipped
	// text and never instead of it.
	ExtraText      string     `json:"extra_text"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	UpdatedByEmail string     `json:"updated_by_email,omitempty"`
}

// NoticeSettingsFor returns the tenant's notice settings, or the defaults.
func (db *DB) NoticeSettingsFor(ctx context.Context, tenantID uuid.UUID) (NoticeSettings, error) {
	var s NoticeSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		var contact *string
		err := tx.QueryRow(ctx, `
			select n.published, n.contact_email, n.extra_text, n.updated_at, coalesce(u.email, '')
			from tenant_notice_settings n
			left join users u on u.id = n.updated_by
			where n.tenant_id = $1`, tenantID,
		).Scan(&s.Published, &contact, &s.ExtraText, &at, &s.UpdatedByEmail)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if contact != nil {
			s.ContactEmail = *contact
		}
		s.UpdatedAt = &at
		return nil
	})
	if err != nil {
		return NoticeSettings{}, fmt.Errorf("store: notice settings: %w", err)
	}
	return s, nil
}

// SetNoticeSettings stores the tenant's notice settings.
func (db *DB) SetNoticeSettings(ctx context.Context, tenantID uuid.UUID, s NoticeSettings, by *uuid.UUID, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_notice_settings
				(tenant_id, published, contact_email, extra_text, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id) do update
			set published = excluded.published,
			    contact_email = excluded.contact_email,
			    extra_text = excluded.extra_text,
			    updated_by = excluded.updated_by,
			    updated_at = excluded.updated_at`,
			tenantID, s.Published, nullable(s.ContactEmail), s.ExtraText, by, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set notice settings: %w", err)
	}
	return nil
}

// PublicNotice is what the public notice page may show for a slug: the
// workspace's display name, its notice settings and its retention windows.
// Nothing else about the tenant is read on that unauthenticated path.
type PublicNotice struct {
	TenantID   uuid.UUID
	TenantName string
	Notice     NoticeSettings
	// Retention is nil when the tenant never set its own windows; the caller
	// supplies the shipped defaults.
	Retention *RetentionSettings
}

// ErrNoPublicNotice means the slug names no live workspace with a published
// notice. Deliberately one error for "no such workspace", "deleted" and "not
// published": the public page answers all three identically.
var ErrNoPublicNotice = errors.New("store: no published notice")

// PublicNoticeBySlug resolves a published notice by workspace slug.
//
// System-scoped because there is no tenant yet -- the slug is the input --
// and it reads only the columns PublicNotice names.
func (db *DB) PublicNoticeBySlug(ctx context.Context, slug string) (PublicNotice, error) {
	var out PublicNotice
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var contact *string
		err := tx.QueryRow(ctx, `
			select t.id, t.name, n.contact_email, n.extra_text
			from tenants t
			join tenant_notice_settings n on n.tenant_id = t.id
			where t.slug = $1 and t.deleted_at is null and n.published`, slug,
		).Scan(&out.TenantID, &out.TenantName, &contact, &out.Notice.ExtraText)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoPublicNotice
		}
		if err != nil {
			return err
		}
		out.Notice.Published = true
		if contact != nil {
			out.Notice.ContactEmail = *contact
		}

		var r RetentionSettings
		err = tx.QueryRow(ctx, `
			select event_days, evidence_days, incident_days, lake_days
			from retention_settings where tenant_id = $1`, out.TenantID,
		).Scan(&r.EventDays, &r.EvidenceDays, &r.IncidentDays, &r.LakeDays)
		switch {
		case err == nil:
			r.TenantID = out.TenantID
			out.Retention = &r
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		return nil
	})
	if errors.Is(err, ErrNoPublicNotice) {
		return PublicNotice{}, ErrNoPublicNotice
	}
	if err != nil {
		return PublicNotice{}, fmt.Errorf("store: public notice: %w", err)
	}
	return out, nil
}
