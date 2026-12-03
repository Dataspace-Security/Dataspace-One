package store

import (
	"context"

	"github.com/dataspace-security/dssone/internal/server/printjob"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SeenPrinters lists printers named on print events. A printer the agent
// never reported is absent. The page image is not selected.
func (db *DB) SeenPrinters(ctx context.Context, tenantID uuid.UUID) ([]printjob.Row, error) {
	var out []printjob.Row
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select destination_detail, count(*)
			from events
			where channel = 'print' and destination_detail <> ''
			group by destination_detail
			order by count(*) desc, destination_detail
			limit 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row printjob.Row
			if err := rows.Scan(&row.Printer, &row.Jobs); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	return out, err
}
