package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// replaceNames swaps a connector's stored names for a new read in one
// statement each way: a read may hold thousands (namepage.MaxNames), and a
// row-by-row insert would hold the transaction for seconds. table is one of
// this package's constants, never caller input.
func replaceNames(ctx context.Context, tx pgx.Tx, table string, tenantID uuid.UUID, at time.Time, names []string) error {
	column := "name"
	switch table {
	case "image_names", "vector_names", "saas_names", "cloud_names", "secret_names", "indexed_names":
	case "hr_emails":
		column = "email"
	default:
		panic("store: replaceNames on " + table)
	}
	if _, err := tx.Exec(ctx, `delete from `+table+` where tenant_id = $1`, tenantID); err != nil {
		return err
	}
	if len(names) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		insert into `+table+` (tenant_id, `+column+`, read_at)
		select $1, n, $3 from unnest($2::text[]) as n
		on conflict do nothing`, tenantID, names, at)
	return err
}
