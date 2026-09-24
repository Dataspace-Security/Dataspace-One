package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TicketingDestination is a generic outbound webhook a tenant points at
// whatever turns a ticket into a Jira issue or a ServiceNow record on their
// side -- see 0036_ticketing.sql's own header for why this is a webhook and
// not a vendor-specific API client.
type TicketingDestination struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"tenant_id"`
	Name     string    `json:"name"`
	URL      string    `json:"url"`
	Enabled  bool      `json:"enabled"`
	// AutoFileTicket files a ticket to this destination the moment an
	// incident breaches its SLA, riding EscalateOverdueIncidents' own
	// exactly-once event -- see 0037_ticketing_auto_file.sql.
	AutoFileTicket bool `json:"auto_file_ticket"`

	// SecretSealed never leaves the server and is omitted from JSON, the same
	// reasoning as SIEMDestination's own field.
	SecretSealed []byte `json:"-"`

	LastOKAt       *time.Time `json:"last_ok_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	LastErrorAt    *time.Time `json:"last_error_at,omitempty"`
	TicketsCreated int64      `json:"tickets_created"`

	CreatedAt time.Time `json:"created_at"`
}

const ticketingColumns = `id, tenant_id, name, url, secret_sealed, enabled,
	last_ok_at, coalesce(last_error, ''), last_error_at, tickets_created, created_at,
	auto_file_ticket`

func scanTicketingDestination(row pgx.Row) (TicketingDestination, error) {
	var d TicketingDestination
	err := row.Scan(&d.ID, &d.TenantID, &d.Name, &d.URL, &d.SecretSealed, &d.Enabled,
		&d.LastOKAt, &d.LastError, &d.LastErrorAt, &d.TicketsCreated, &d.CreatedAt,
		&d.AutoFileTicket)
	return d, err
}

// PutTicketingDestination creates or replaces one by name, the same
// upsert-by-name shape PutSIEMDestination uses.
func (db *DB) PutTicketingDestination(ctx context.Context, d TicketingDestination, by *uuid.UUID) (TicketingDestination, error) {
	err := db.InTenant(ctx, d.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into ticketing_destinations
				(id, tenant_id, name, url, secret_sealed, enabled, auto_file_ticket, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			on conflict (tenant_id, name) do update
			set url              = excluded.url,
			    secret_sealed    = coalesce(excluded.secret_sealed, ticketing_destinations.secret_sealed),
			    enabled          = excluded.enabled,
			    auto_file_ticket = excluded.auto_file_ticket
			returning id, created_at`,
			NewID(), d.TenantID, d.Name, d.URL, d.SecretSealed, d.Enabled, d.AutoFileTicket, by,
		).Scan(&d.ID, &d.CreatedAt)
	})
	if err != nil {
		return TicketingDestination{}, fmt.Errorf("store: put ticketing destination: %w", err)
	}
	return d, nil
}

func (db *DB) ListTicketingDestinations(ctx context.Context, tenantID uuid.UUID) ([]TicketingDestination, error) {
	var out []TicketingDestination
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+ticketingColumns+` from ticketing_destinations order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanTicketingDestination(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

func (db *DB) DeleteTicketingDestination(ctx context.Context, tenantID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from ticketing_destinations where name = $1`, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RecordTicketingSuccess advances the health fields after a ticket is
// actually sent -- mirrors AdvanceSIEMCursor's clearing of the failure
// state, without a cursor since this is one-shot, not a stream.
func (db *DB) RecordTicketingSuccess(ctx context.Context, tenantID, destID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update ticketing_destinations
			set tickets_created = tickets_created + 1,
			    last_ok_at      = now(),
			    last_error      = null,
			    last_error_at   = null
			where id = $1`, destID)
		return err
	})
}

// RecordTicketingFailure stores why a delivery failed, for the console --
// the same reasoning RecordSIEMFailure states.
func (db *DB) RecordTicketingFailure(ctx context.Context, tenantID, destID uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update ticketing_destinations
			set last_error = $2, last_error_at = now()
			where id = $1`, destID, clip(reason, 500))
		return err
	})
}
