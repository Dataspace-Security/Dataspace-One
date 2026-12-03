package store

import (
	"context"

	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AIHostTier is one host the workspace labelled enterprise or consumer.
type AIHostTier struct {
	Host string `json:"host"`
	Tier string `json:"tier"`
}

// ReplaceAIHostTiers replaces the workspace's list. An empty list clears it.
func (db *DB) ReplaceAIHostTiers(ctx context.Context, tenantID uuid.UUID, rows []AIHostTier) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from ai_host_tiers where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := tx.Exec(ctx, `
				insert into ai_host_tiers (tenant_id, host, tier) values ($1, $2, $3)`,
				tenantID, row.Host, row.Tier); err != nil {
				return err
			}
		}
		return nil
	})
}

// AIHostTiers lists the labels, host order.
func (db *DB) AIHostTiers(ctx context.Context, tenantID uuid.UUID) ([]AIHostTier, error) {
	var out []AIHostTier
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select host, tier from ai_host_tiers where tenant_id = $1 order by host`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row AIHostTier
			if err := rows.Scan(&row.Host, &row.Tier); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}

// AIHostTierFor returns the label for one host. An unknown host is empty.
func (db *DB) AIHostTierFor(ctx context.Context, tenantID uuid.UUID, host string) (string, error) {
	var tier string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select tier from ai_host_tiers where tenant_id = $1 and host = $2`,
			tenantID, host).Scan(&tier)
		if errors.Is(err, pgx.ErrNoRows) {
			tier = ""
			return nil
		}
		return err
	})
	return tier, err
}
