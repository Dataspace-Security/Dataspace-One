package store

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ClaimFirstSeen records that actor was seen for kind/key and reports whether
// this call inserted the row. A later call, including after event retention
// has deleted the events, is not a first sight (N15).
func (db *DB) ClaimFirstSeen(ctx context.Context, tenantID uuid.UUID, kind, actor, key string, at time.Time) (bool, error) {
	kind = strings.TrimSpace(kind)
	actor = strings.TrimSpace(actor)
	key = strings.TrimSpace(key)
	if actor == "" || key == "" || (kind != "destination" && kind != "channel") {
		return false, nil
	}
	var first bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into risk_first_seen (tenant_id, kind, actor_user, seen_key, first_at)
			values ($1, $2, $3, $4, $5)
			on conflict do nothing`,
			tenantID, kind, actor, key, at.UTC())
		if err != nil {
			return err
		}
		first = tag.RowsAffected() == 1
		return nil
	})
	return first, err
}
