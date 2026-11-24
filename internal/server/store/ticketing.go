package store

import (
	"context"
	"encoding/json"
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

	// Kind is webhook (0036) or a native client: servicenow, jira_cloud,
	// jira_dc (0111). Config is that kind's non-secret settings.
	Kind   string          `json:"kind"`
	Config json.RawMessage `json:"config"`
	// AutoCreate opens a record when an incident opens, for incidents at or
	// above MinSeverity and MinRisk.
	AutoCreate  bool   `json:"auto_create"`
	MinSeverity string `json:"min_severity"`
	MinRisk     int    `json:"min_risk"`
	// OnExternalResolve is what a record resolved on the far side does
	// here: "annotate" adds a note, "resolve" resolves the incident as
	// ResolveAs and adds the note.
	OnExternalResolve string `json:"on_external_resolve"`
	ResolveAs         string `json:"resolve_as"`
	// LastSyncAt and LastSyncError are the status poll's health.
	LastSyncAt    *time.Time `json:"last_sync_at,omitempty"`
	LastSyncError string     `json:"last_sync_error,omitempty"`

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
	auto_file_ticket, kind, config, auto_create, min_severity, min_risk,
	on_external_resolve, resolve_as, last_sync_at, coalesce(last_sync_error, '')`

func scanTicketingDestination(row pgx.Row) (TicketingDestination, error) {
	var d TicketingDestination
	err := row.Scan(&d.ID, &d.TenantID, &d.Name, &d.URL, &d.SecretSealed, &d.Enabled,
		&d.LastOKAt, &d.LastError, &d.LastErrorAt, &d.TicketsCreated, &d.CreatedAt,
		&d.AutoFileTicket, &d.Kind, &d.Config, &d.AutoCreate, &d.MinSeverity, &d.MinRisk,
		&d.OnExternalResolve, &d.ResolveAs, &d.LastSyncAt, &d.LastSyncError)
	return d, err
}

// PutTicketingDestination creates or replaces one by name, the same
// upsert-by-name shape PutSIEMDestination uses.
func (db *DB) PutTicketingDestination(ctx context.Context, d TicketingDestination, by *uuid.UUID) (TicketingDestination, error) {
	if d.Kind == "" {
		d.Kind = "webhook"
	}
	if len(d.Config) == 0 {
		d.Config = json.RawMessage(`{}`)
	}
	if d.MinSeverity == "" {
		d.MinSeverity = "high"
	}
	if d.OnExternalResolve == "" {
		d.OnExternalResolve = "annotate"
	}
	if d.ResolveAs == "" {
		d.ResolveAs = "true_positive"
	}
	err := db.InTenant(ctx, d.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into ticketing_destinations
				(id, tenant_id, name, url, secret_sealed, enabled, auto_file_ticket, created_by,
				 kind, config, auto_create, min_severity, min_risk, on_external_resolve, resolve_as)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
			on conflict (tenant_id, name) do update
			set url                 = excluded.url,
			    secret_sealed       = case
			        -- A new kind with no new credential does not inherit the
			        -- old kind's: a webhook signing key is not a Jira token.
			        when excluded.secret_sealed is null and ticketing_destinations.kind <> excluded.kind then null
			        else coalesce(excluded.secret_sealed, ticketing_destinations.secret_sealed)
			    end,
			    enabled             = excluded.enabled,
			    auto_file_ticket    = excluded.auto_file_ticket,
			    kind                = excluded.kind,
			    config              = excluded.config,
			    auto_create         = excluded.auto_create,
			    min_severity        = excluded.min_severity,
			    min_risk            = excluded.min_risk,
			    on_external_resolve = excluded.on_external_resolve,
			    resolve_as          = excluded.resolve_as
			returning id, created_at, secret_sealed`,
			NewID(), d.TenantID, d.Name, d.URL, d.SecretSealed, d.Enabled, d.AutoFileTicket, by,
			d.Kind, d.Config, d.AutoCreate, d.MinSeverity, d.MinRisk, d.OnExternalResolve, d.ResolveAs,
		).Scan(&d.ID, &d.CreatedAt, &d.SecretSealed)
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

// TicketingDestinationByName reads one destination.
func (db *DB) TicketingDestinationByName(ctx context.Context, tenantID uuid.UUID, name string) (TicketingDestination, error) {
	var d TicketingDestination
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		d, err = scanTicketingDestination(tx.QueryRow(ctx,
			`select `+ticketingColumns+` from ticketing_destinations where name = $1`, name))
		return err
	})
	return d, err
}

// NativeTicketingDestinations returns every tenant's enabled ServiceNow and
// Jira destinations, for the status poll. System-scoped, like
// EnabledSIEMDestinations: the poll is one worker across all tenants.
func (db *DB) NativeTicketingDestinations(ctx context.Context) ([]TicketingDestination, error) {
	var out []TicketingDestination
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+ticketingColumns+` from ticketing_destinations
			where enabled and kind <> 'webhook' order by tenant_id, name`)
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

// RecordTicketingSync stores the status poll's outcome: reason empty is a
// clean pass.
func (db *DB) RecordTicketingSync(ctx context.Context, tenantID, destID uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update ticketing_destinations
			set last_sync_at = now(), last_sync_error = nullif($2, '')
			where id = $1`, destID, clip(reason, 500))
		return err
	})
}
