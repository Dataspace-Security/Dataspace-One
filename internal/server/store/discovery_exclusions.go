package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DiscoveryExclusions returns the directories this tenant's scan skips.
// No row means none.
func (db *DB) DiscoveryExclusions(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var patterns []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select patterns from discovery_exclusions where tenant_id = $1`, tenantID).Scan(&patterns)
		if err == pgx.ErrNoRows {
			patterns = nil
			return nil
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: discovery exclusions: %w", err)
	}
	if patterns == nil {
		return []string{}, nil
	}
	return patterns, nil
}

// PutDiscoveryExclusions replaces the tenant's skip list.
func (db *DB) PutDiscoveryExclusions(ctx context.Context, tenantID uuid.UUID, patterns []string) error {
	if patterns == nil {
		patterns = []string{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into discovery_exclusions (tenant_id, patterns)
			values ($1, $2)
			on conflict (tenant_id) do update set patterns = excluded.patterns`,
			tenantID, patterns)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: put discovery exclusions: %w", err)
	}
	return nil
}
