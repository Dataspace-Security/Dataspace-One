package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ReleaseChannel is the workspace's release channel (migration 0593):
// "stable" unless it chose "beta".
func (db *DB) ReleaseChannel(ctx context.Context, tenantID uuid.UUID) (string, error) {
	channel := "stable"
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.releaseChannelTx(ctx, tx, &channel)
	})
	return channel, err
}

// ReleaseChannelTx is ReleaseChannel inside a transaction the caller holds.
func (db *DB) ReleaseChannelTx(ctx context.Context, tx pgx.Tx) (string, error) {
	channel := "stable"
	err := db.releaseChannelTx(ctx, tx, &channel)
	return channel, err
}

func (db *DB) releaseChannelTx(ctx context.Context, tx pgx.Tx, channel *string) error {
	err := tx.QueryRow(ctx, `select channel from tenant_release_settings`).Scan(channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}

// SetReleaseChannel records the workspace's channel.
func (db *DB) SetReleaseChannel(ctx context.Context, tenantID uuid.UUID, channel, by string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_release_settings (tenant_id, channel, updated_by) values ($1, $2, $3)
			on conflict (tenant_id) do update set channel = $2, updated_by = $3, updated_at = now()`,
			tenantID, channel, by)
		return err
	})
}
