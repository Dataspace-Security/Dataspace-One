package store

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PRD 45 (0413): partner branding and usage metering.

// MaxPartnerLogo bounds a logo.
const MaxPartnerLogo = 64 << 10

// PartnerBranding is what a partner shows its customers.
type PartnerBranding struct {
	PartnerID    uuid.UUID  `json:"partner_id"`
	DisplayName  string     `json:"display_name"`
	SupportEmail string     `json:"support_email,omitempty"`
	SupportURL   string     `json:"support_url,omitempty"`
	SupportPhone string     `json:"support_phone,omitempty"`
	HasLogo      bool       `json:"has_logo"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

// CheckBranding validates the text fields of a branding change.
func CheckBranding(b PartnerBranding) (PartnerBranding, error) {
	b.DisplayName = strings.TrimSpace(b.DisplayName)
	b.SupportEmail = strings.TrimSpace(b.SupportEmail)
	b.SupportURL = strings.TrimSpace(b.SupportURL)
	b.SupportPhone = strings.TrimSpace(b.SupportPhone)
	if len(b.DisplayName) > 120 {
		return b, errors.New("store: the display name is longer than 120 characters")
	}
	if b.SupportEmail != "" {
		if a, err := mail.ParseAddress(b.SupportEmail); err != nil || a.Address != b.SupportEmail || len(b.SupportEmail) > 320 {
			return b, errors.New("store: the support email is not an address")
		}
	}
	if b.SupportURL != "" {
		u, err := url.Parse(b.SupportURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(b.SupportURL) > 500 {
			return b, errors.New("store: the support page must be an https address")
		}
	}
	if len(b.SupportPhone) > 40 || strings.ContainsAny(b.SupportPhone, "<>\"'\r\n") {
		return b, errors.New("store: the support phone number is not valid")
	}
	return b, nil
}

// PutPartnerBranding saves the text fields; the logo is set apart.
func (db *DB) PutPartnerBranding(ctx context.Context, partnerID uuid.UUID, b PartnerBranding, by string, now time.Time) error {
	b, err := CheckBranding(b)
	if err != nil {
		return err
	}
	return db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into partner_branding (partner_tenant_id, display_name, support_email, support_url, support_phone, updated_at, updated_by)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (partner_tenant_id) do update
			set display_name = excluded.display_name, support_email = excluded.support_email,
			    support_url = excluded.support_url, support_phone = excluded.support_phone,
			    updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			partnerID, b.DisplayName, b.SupportEmail, b.SupportURL, b.SupportPhone, now, by)
		return err
	})
}

// PutPartnerLogo stores (or with nil, removes) the logo. contentType must
// be what the bytes are, as SniffLogo decided.
func (db *DB) PutPartnerLogo(ctx context.Context, partnerID uuid.UUID, logo []byte, contentType, by string, now time.Time) error {
	if len(logo) > MaxPartnerLogo {
		return fmt.Errorf("store: the logo is larger than %d KB", MaxPartnerLogo>>10)
	}
	if logo == nil {
		contentType = ""
	}
	return db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into partner_branding (partner_tenant_id, logo, logo_type, updated_at, updated_by)
			values ($1, $2, $3, $4, $5)
			on conflict (partner_tenant_id) do update
			set logo = excluded.logo, logo_type = excluded.logo_type,
			    updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			partnerID, logo, contentType, now, by)
		return err
	})
}

// SniffLogo returns the image type of b, accepting only PNG and JPEG by
// their magic bytes: never SVG (script) and never a name's say-so.
func SniffLogo(b []byte) (string, bool) {
	switch {
	case len(b) > 8 && string(b[:8]) == "\x89PNG\r\n\x1a\n":
		return "image/png", true
	case len(b) > 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return "image/jpeg", true
	}
	return "", false
}

// PartnerBrandingOf reads a partner's branding as the partner. A partner with
// none set has its workspace name.
func (db *DB) PartnerBrandingOf(ctx context.Context, partnerID uuid.UUID) (PartnerBranding, error) {
	var b PartnerBranding
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select t.id, coalesce(nullif(b.display_name, ''), t.name), coalesce(b.support_email, ''),
			       coalesce(b.support_url, ''), coalesce(b.support_phone, ''), b.logo is not null, b.updated_at
			from tenants t left join partner_branding b on b.partner_tenant_id = t.id
			where t.id = $1 and t.partner`, partnerID).
			Scan(&b.PartnerID, &b.DisplayName, &b.SupportEmail, &b.SupportURL, &b.SupportPhone, &b.HasLogo, &b.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return b, ErrNotPartner
	}
	return b, err
}

// ManagedBy lists the branding of every partner actively linked to a
// customer: what its console shows as "managed by".
func (db *DB) ManagedBy(ctx context.Context, customerID uuid.UUID) ([]PartnerBranding, error) {
	var out []PartnerBranding
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.id, coalesce(nullif(b.display_name, ''), t.name), coalesce(b.support_email, ''),
			       coalesce(b.support_url, ''), coalesce(b.support_phone, ''), b.logo is not null, b.updated_at
			from partner_customers l
			join tenants t on t.id = l.partner_tenant_id and t.partner and t.deleted_at is null
			left join partner_branding b on b.partner_tenant_id = t.id
			where l.customer_tenant_id = $1 and l.revoked_at is null
			order by l.linked_at`, customerID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b PartnerBranding
			if err := rows.Scan(&b.PartnerID, &b.DisplayName, &b.SupportEmail, &b.SupportURL, &b.SupportPhone, &b.HasLogo, &b.UpdatedAt); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// PartnerLogoFor returns a partner's logo to a reader allowed to see it:
// the partner itself, or a customer actively linked to it.
func (db *DB) PartnerLogoFor(ctx context.Context, readerTenant, partnerID uuid.UUID) ([]byte, string, error) {
	var logo []byte
	var ct string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select b.logo, b.logo_type from partner_branding b
			where b.partner_tenant_id = $1 and b.logo is not null
			  and ($2 = $1 or exists (select 1 from partner_customers l where l.partner_tenant_id = $1
			                          and l.customer_tenant_id = $2 and l.revoked_at is null))`,
			partnerID, readerTenant).Scan(&logo, &ct)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrNotPartner
	}
	return logo, ct, err
}

// RecordPartnerUsage writes today's reading for every active link: the
// day's peak of devices (a later, lower reading never lowers it). Returns how
// many customers were read.
func (db *DB) RecordPartnerUsage(ctx context.Context, now time.Time) (int, error) {
	type link struct{ partner, customer uuid.UUID }
	var links []link
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select l.partner_tenant_id, l.customer_tenant_id from partner_customers l
			join tenants p on p.id = l.partner_tenant_id and p.partner and p.deleted_at is null
			join tenants c on c.id = l.customer_tenant_id and c.deleted_at is null
			where l.revoked_at is null`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l link
			if err := rows.Scan(&l.partner, &l.customer); err != nil {
				return err
			}
			links = append(links, l)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	day := now.UTC().Format("2006-01-02")
	n := 0
	for _, l := range links {
		ru, err := db.PartnerCustomerRollup(ctx, l.customer, now)
		if err != nil {
			continue // one customer unreadable must not stop the rest
		}
		if err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				insert into partner_usage_daily (partner_tenant_id, customer_tenant_id, day, devices, reporting, patch_endpoints, recorded_at)
				values ($1, $2, $3, $4, $5, $6, $7)
				on conflict (partner_tenant_id, customer_tenant_id, day) do update
				set devices = greatest(partner_usage_daily.devices, excluded.devices),
				    reporting = greatest(partner_usage_daily.reporting, excluded.reporting),
				    patch_endpoints = greatest(partner_usage_daily.patch_endpoints, excluded.patch_endpoints),
				    recorded_at = excluded.recorded_at`,
				l.partner, l.customer, day, ru.Devices, ru.Reporting, ru.PatchEndpoints, now)
			return err
		}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// UsageMonth is one customer's metered month.
type UsageMonth struct {
	CustomerID         uuid.UUID `json:"customer_id"`
	CustomerName       string    `json:"customer_name"`
	CustomerSlug       string    `json:"customer_slug"`
	DaysMetered        int       `json:"days_metered"`
	PeakDevices        int       `json:"peak_devices"`
	AverageDevices     float64   `json:"average_devices"`
	DeviceDays         int       `json:"device_days"`
	PeakPatchEndpoints int       `json:"peak_patch_endpoints"`
}

// PartnerUsage sums a month of readings per customer, for the partner
// (customerID nil: all its customers) or for one customer's own view.
func (db *DB) PartnerUsage(ctx context.Context, partnerID uuid.UUID, customerID *uuid.UUID, month time.Time) ([]UsageMonth, error) {
	start := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	var out []UsageMonth
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select u.customer_tenant_id, c.name, c.slug, count(*), max(u.devices),
			       round(avg(u.devices)::numeric, 1)::float8, sum(u.devices), max(u.patch_endpoints)
			from partner_usage_daily u join tenants c on c.id = u.customer_tenant_id
			where u.partner_tenant_id = $1 and u.day >= $2 and u.day < $3
			  and ($4::uuid is null or u.customer_tenant_id = $4)
			group by u.customer_tenant_id, c.name, c.slug
			order by c.name`, partnerID, start, end, customerID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m UsageMonth
			if err := rows.Scan(&m.CustomerID, &m.CustomerName, &m.CustomerSlug, &m.DaysMetered, &m.PeakDevices,
				&m.AverageDevices, &m.DeviceDays, &m.PeakPatchEndpoints); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}
