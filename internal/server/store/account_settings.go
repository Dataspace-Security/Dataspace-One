package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaxCorporateDomains bounds the corporate-domain list; the column's own
// check constraint says the same.
const MaxCorporateDomains = 100

// AccountSettings is the tenant's account configuration: the email domains
// that are its own, which destination.account compares a site's signed-in
// account against. Compiled into every bundle.
type AccountSettings struct {
	CorporateDomains []string   `json:"corporate_domains"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
}

// AccountSettings returns the tenant's settings, or an empty list when it
// has not configured any.
func (db *DB) AccountSettings(ctx context.Context, tenantID uuid.UUID) (AccountSettings, error) {
	s := AccountSettings{CorporateDomains: []string{}}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx,
			`select corporate_domains, updated_at from tenant_account_settings where tenant_id = $1`,
			tenantID).Scan(&s.CorporateDomains, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			s.UpdatedAt = &at
		}
		return err
	})
	if err != nil {
		return AccountSettings{}, fmt.Errorf("store: account settings: %w", err)
	}
	if s.CorporateDomains == nil {
		s.CorporateDomains = []string{}
	}
	return s, nil
}

// SetCorporateDomains replaces the tenant's corporate domains. The caller
// normalises and validates them (internal/server/api); this only stores.
func (db *DB) SetCorporateDomains(ctx context.Context, tenantID uuid.UUID, domains []string, by *uuid.UUID, now time.Time) error {
	if len(domains) > MaxCorporateDomains {
		return fmt.Errorf("store: at most %d corporate domains", MaxCorporateDomains)
	}
	if domains == nil {
		domains = []string{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_account_settings (tenant_id, corporate_domains, updated_by, updated_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update
			set corporate_domains = excluded.corporate_domains,
			    updated_by = excluded.updated_by,
			    updated_at = excluded.updated_at`,
			tenantID, domains, by, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set corporate domains: %w", err)
	}
	return nil
}
