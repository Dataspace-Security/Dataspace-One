package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SeenAIHost is one destination host already named on an AI prompt or response.
type SeenAIHost struct {
	Host    string `json:"host"`
	Prompts int    `json:"prompts"`
}

// SeenAIHosts lists hosts this workspace's agents have already reported.
// A host the agent never saw is absent. At most 100, busiest first.
func (db *DB) SeenAIHosts(ctx context.Context, tenantID uuid.UUID) ([]SeenAIHost, error) {
	var out []SeenAIHost
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select destination_detail, count(*)
			from events
			where channel in ('ai_prompt', 'ai_response')
			  and destination_detail <> ''
			group by destination_detail
			order by count(*) desc, destination_detail
			limit 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row SeenAIHost
			if err := rows.Scan(&row.Host, &row.Prompts); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}
