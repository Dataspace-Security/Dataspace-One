package store

import (
	"context"

	"github.com/dataspace-security/dssone/internal/server/printjob"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SeenPrinters lists printers named on print events. A printer the agent
// never reported is absent.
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

// AnyPrintStamped is true when at least one print event in the tenant has a
// confirmed page stamp (print_stamped). Job observation alone never sets it.
func (db *DB) AnyPrintStamped(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var any bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists(
				select 1 from events
				where channel = 'print' and print_stamped
			)`).Scan(&any)
	})
	return any, err
}
