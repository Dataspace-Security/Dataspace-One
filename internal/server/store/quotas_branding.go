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

// Per-tenant quotas and branding (0534).

// TenantQuotas is a workspace's limits; nil is "no limit".
type TenantQuotas struct {
	MaxDevices        *int64     `json:"max_devices"`
	MaxAPICallsPerDay *int64     `json:"max_api_calls_per_day"`
	MaxStorageBytes   *int64     `json:"max_storage_bytes"`
	UpdatedBy         string     `json:"updated_by,omitempty"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
}

// QuotaError is a refusal that names the quota and its number, so every
// caller can answer with the same clear sentence.
type QuotaError struct {
	Quota string // "devices", "api_calls_per_day", "storage_bytes"
	Limit int64
	Used  int64
}

func (e *QuotaError) Error() string {
	switch e.Quota {
	case "devices":
		return fmt.Sprintf("this workspace has reached its device quota (%d devices); retire a device or ask for a higher quota", e.Limit)
	case "api_calls_per_day":
		return fmt.Sprintf("this workspace has used its API call quota for today (%d calls); it resets at 00:00 UTC", e.Limit)
	case "storage_bytes":
		return fmt.Sprintf("this would take the workspace past its storage quota (%d bytes, %d in use); delete stored files or ask for a higher quota", e.Limit, e.Used)
	}
	return "quota exceeded"
}

// ErrQuota matches any *QuotaError with errors.Is.
var ErrQuota = errors.New("store: quota exceeded")

// Is lets errors.Is(err, ErrQuota) match.
func (e *QuotaError) Is(target error) bool { return target == ErrQuota }

func scanQuotasTx(ctx context.Context, tx pgx.Tx, lock bool) (TenantQuotas, error) {
	var q TenantQuotas
	var by string
	var at time.Time
	sql := `select max_devices, max_api_calls_per_day, max_storage_bytes, updated_by, updated_at from tenant_quotas`
	if lock {
		sql += ` for update`
	}
	err := tx.QueryRow(ctx, sql).Scan(&q.MaxDevices, &q.MaxAPICallsPerDay, &q.MaxStorageBytes, &by, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantQuotas{}, nil
	}
	if err != nil {
		return TenantQuotas{}, err
	}
	q.UpdatedBy, q.UpdatedAt = by, &at
	return q, nil
}

// QuotasFor reads a workspace's quotas; none set is the zero value.
func (db *DB) QuotasFor(ctx context.Context, tenantID uuid.UUID) (TenantQuotas, error) {
	var q TenantQuotas
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		q, err = scanQuotasTx(ctx, tx, false)
		return err
	})
	return q, err
}

// PutQuotas sets a workspace's quotas. by names who set them (an operator
// address or "owner:<email>").
func (db *DB) PutQuotas(ctx context.Context, tenantID uuid.UUID, q TenantQuotas, by string) error {
	for _, v := range []*int64{q.MaxDevices, q.MaxAPICallsPerDay, q.MaxStorageBytes} {
		if v != nil && *v < 0 {
			return errors.New("store: a quota cannot be negative")
		}
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_quotas (tenant_id, max_devices, max_api_calls_per_day, max_storage_bytes, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, now())
			on conflict (tenant_id) do update set
			    max_devices = excluded.max_devices,
			    max_api_calls_per_day = excluded.max_api_calls_per_day,
			    max_storage_bytes = excluded.max_storage_bytes,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, q.MaxDevices, q.MaxAPICallsPerDay, q.MaxStorageBytes, by)
		return err
	})
}

// checkDeviceQuotaTx refuses a new device past max_devices. The quota row is
// locked so two enrolments racing for the last seat cannot both win; a
// machine id the workspace already has (a re-enrolment) never counts as new.
func checkDeviceQuotaTx(ctx context.Context, tx pgx.Tx, machineID string) error {
	q, err := scanQuotasTx(ctx, tx, true)
	if err != nil || q.MaxDevices == nil {
		return err
	}
	var exists bool
	var n int64
	if err := tx.QueryRow(ctx, `
		select exists (select 1 from devices where machine_id = $1 and (retired_at is null or auto_retired)),
		       (select count(*) from devices where retired_at is null)`, machineID).Scan(&exists, &n); err != nil {
		return err
	}
	if !exists && n >= *q.MaxDevices {
		return &QuotaError{Quota: "devices", Limit: *q.MaxDevices, Used: n}
	}
	return nil
}

// StorageUsed is the bytes this server keeps for a workspace: compliance
// evidence uploads and retrieved files still held.
func storageUsedTx(ctx context.Context, tx pgx.Tx) (int64, error) {
	var n int64
	err := tx.QueryRow(ctx, `
		select coalesce((select sum(size_bytes) from compliance_evidence), 0)
		     + coalesce((select sum(octet_length(content_sealed)) from file_retrievals where content_sealed is not null), 0)`).Scan(&n)
	return n, err
}

// StorageUsed reads storageUsedTx in its own transaction.
func (db *DB) StorageUsed(ctx context.Context, tenantID uuid.UUID) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		n, err = storageUsedTx(ctx, tx)
		return err
	})
	return n, err
}

// CheckStorageQuotaTx refuses adding bytes past max_storage_bytes. Callers
// run it in the transaction that stores the bytes.
func CheckStorageQuotaTx(ctx context.Context, tx pgx.Tx, adding int64) error {
	q, err := scanQuotasTx(ctx, tx, true)
	if err != nil || q.MaxStorageBytes == nil {
		return err
	}
	used, err := storageUsedTx(ctx, tx)
	if err != nil {
		return err
	}
	if used+adding > *q.MaxStorageBytes {
		return &QuotaError{Quota: "storage_bytes", Limit: *q.MaxStorageBytes, Used: used}
	}
	return nil
}

// --- Branding --------------------------------------------------------------

// TenantBranding is a workspace's own look.
type TenantBranding struct {
	ProductName  string     `json:"product_name"`
	PrimaryColor string     `json:"primary_color"`
	AccentColor  string     `json:"accent_color"`
	HasLogo      bool       `json:"has_logo"`
	UpdatedBy    string     `json:"updated_by,omitempty"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

// ValidColor is "" or #rrggbb.
func ValidColor(c string) bool {
	if c == "" {
		return true
	}
	if len(c) != 7 || c[0] != '#' {
		return false
	}
	for _, r := range c[1:] {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

// BrandingOf reads a workspace's branding; none set is the zero value.
func (db *DB) BrandingOf(ctx context.Context, tenantID uuid.UUID) (TenantBranding, error) {
	var b TenantBranding
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, `
			select product_name, primary_color, accent_color, logo is not null, updated_by, updated_at
			from tenant_branding`).Scan(&b.ProductName, &b.PrimaryColor, &b.AccentColor, &b.HasLogo, &b.UpdatedBy, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		b.UpdatedAt = &at
		return err
	})
	return b, err
}

// PutBranding sets the name and colours, keeping the logo.
func (db *DB) PutBranding(ctx context.Context, tenantID uuid.UUID, b TenantBranding, by string) error {
	b.ProductName = strings.TrimSpace(b.ProductName)
	switch {
	case len([]rune(b.ProductName)) > 60:
		return errors.New("store: the product name is longer than 60 characters")
	case strings.ContainsAny(b.ProductName, "<>\r\n"):
		return errors.New("store: the product name cannot contain < > or line breaks")
	case !ValidColor(b.PrimaryColor) || !ValidColor(b.AccentColor):
		return errors.New("store: colours must be written as #rrggbb")
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_branding (tenant_id, product_name, primary_color, accent_color, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, now())
			on conflict (tenant_id) do update set
			    product_name = excluded.product_name, primary_color = excluded.primary_color,
			    accent_color = excluded.accent_color, updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, b.ProductName, strings.ToLower(b.PrimaryColor), strings.ToLower(b.AccentColor), by)
		return err
	})
}

// PutBrandingLogo stores (or with nil, removes) the logo. The caller has
// already sniffed it (SniffLogo) and bounded it (MaxPartnerLogo).
func (db *DB) PutBrandingLogo(ctx context.Context, tenantID uuid.UUID, logo []byte, contentType, by string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_branding (tenant_id, logo, logo_type, updated_by, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id) do update set
			    logo = excluded.logo, logo_type = excluded.logo_type,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, logo, contentType, by)
		return err
	})
}

// BrandingLogo reads the logo, or pgx.ErrNoRows when there is none.
func (db *DB) BrandingLogo(ctx context.Context, tenantID uuid.UUID) ([]byte, string, error) {
	var logo []byte
	var ct string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select logo, logo_type from tenant_branding where logo is not null`).Scan(&logo, &ct)
	})
	return logo, ct, err
}
