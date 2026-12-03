package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AIPromptsSince counts AI prompts this person already has since the given
// time. The event being scored is not in the table yet.
func (db *DB) AIPromptsSince(ctx context.Context, tenantID uuid.UUID, actor string, since time.Time) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from events
			where channel = 'ai_prompt' and actor_user = $1 and occurred_at >= $2`,
			actor, since).Scan(&n)
	})
	return n, err
}
