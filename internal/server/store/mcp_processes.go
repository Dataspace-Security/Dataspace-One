package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ReplaceMCPProcesses replaces the workspace's process list. An empty list clears it.
func (db *DB) ReplaceMCPProcesses(ctx context.Context, tenantID uuid.UUID, names []string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from mcp_processes where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := tx.Exec(ctx, `
				insert into mcp_processes (tenant_id, name) values ($1, $2)`,
				tenantID, name); err != nil {
				return err
			}
		}
		return nil
	})
}

// MCPProcesses lists the names in order.
func (db *DB) MCPProcesses(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from mcp_processes where tenant_id = $1 order by name`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			out = append(out, name)
		}
		return rows.Err()
	})
	return out, err
}
