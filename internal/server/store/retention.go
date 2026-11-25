package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RetentionSettings is one tenant's per-class retention, in days.
//
// The defaults are not here. They live in internal/server/retention, because a
// default is a product decision and this package's job is storage; the floors
// that stop a bad value reaching the database are check constraints in
// 0017_retention.sql. See the header there for why the two are kept apart.
type RetentionSettings struct {
	TenantID uuid.UUID `json:"-"`

	EventDays    int `json:"event_days"`
	EvidenceDays int `json:"evidence_days"`
	IncidentDays int `json:"incident_days"`
	// LakeDays is the cold log-lake window (0077). Zero only ever appears on a
	// value that was not read from the database, e.g. an old client's PUT body.
	LakeDays int `json:"lake_days"`

	// A pointer so that the defaults serialise without one. A zero time.Time
	// goes out as "0001-01-01T00:00:00Z", which any client that formats dates
	// renders as a real one -- two thousand years ago, but real.
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	UpdatedBy *uuid.UUID `json:"updated_by,omitempty"`
	// Resolved from UpdatedBy the same way Device.RetiredByEmail and
	// Incident.AssignedEmail/ResolvedEmail already are: a raw id answers
	// nothing on its own, and "who shortened retention" is asked under
	// pressure, not "which uuid did it". Empty, not an error, when the
	// account has since been deleted or no change was ever recorded.
	UpdatedByEmail string `json:"updated_by_email,omitempty"`

	// Default reports that no row exists and these are the shipped values. The
	// console says so rather than showing numbers that look chosen.
	Default bool `json:"is_default"`
}

// DefaultLakeDays is the shipped log-lake window. It is the one default this
// package knows, because PutRetentionSettings must be able to insert a row for
// a caller that did not name lake_days (an old console client, a test written
// before 0077) and a NOT NULL column needs a value. It must equal the column
// default in 0077_retention_lake_days.sql; retention.Defaults.LakeDays is set
// from it and a store test asserts the database agrees.
const DefaultLakeDays = 365

// ErrNoRetentionSettings means the tenant has never set any. The caller supplies
// the defaults; this package does not invent them.
var ErrNoRetentionSettings = errors.New("store: tenant has no retention settings")

// RetentionSettingsFor reads one tenant's settings, or ErrNoRetentionSettings.
func (db *DB) RetentionSettingsFor(ctx context.Context, tenantID uuid.UUID) (RetentionSettings, error) {
	var s RetentionSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select rs.tenant_id, rs.event_days, rs.evidence_days, rs.incident_days, rs.lake_days,
			       rs.updated_at, rs.updated_by, coalesce(u.email, '')
			from retention_settings rs
			left join users u on u.id = rs.updated_by`,
		).Scan(&s.TenantID, &s.EventDays, &s.EvidenceDays, &s.IncidentDays, &s.LakeDays,
			&s.UpdatedAt, &s.UpdatedBy, &s.UpdatedByEmail)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return RetentionSettings{}, ErrNoRetentionSettings
	}
	if err != nil {
		return RetentionSettings{}, fmt.Errorf("store: read retention settings: %w", err)
	}
	return s, nil
}

// PutRetentionSettings writes a tenant's settings, replacing any existing row.
//
// Upsert rather than insert-or-update-by-hand: there is exactly one row per
// tenant and the primary key says so, so the conflict is the intended path
// rather than an error case.
func (db *DB) PutRetentionSettings(ctx context.Context, s RetentionSettings) (RetentionSettings, error) {
	var out RetentionSettings
	err := db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = PutRetentionSettingsTx(ctx, tx, s)
		return err
	})
	if err != nil {
		return RetentionSettings{}, fmt.Errorf("store: put retention settings: %w", err)
	}
	return out, nil
}

// PutRetentionSettingsTx is PutRetentionSettings inside a tenant transaction
// the caller already holds, so an approved change commits with its audit row.
func PutRetentionSettingsTx(ctx context.Context, tx pgx.Tx, s RetentionSettings) (RetentionSettings, error) {
	var out RetentionSettings

	// A zero LakeDays means "the caller did not say" (a client or test that
	// predates 0077). A new row then takes the shipped default and an existing
	// row keeps what it has, so the 30..3650 check constraint is never asked to
	// accept a 0 that nobody chose.
	lakeDays, lakeGiven := s.LakeDays, s.LakeDays != 0
	if !lakeGiven {
		lakeDays = DefaultLakeDays
	}

	err := tx.QueryRow(ctx, `
			with upserted as (
				insert into retention_settings
					(tenant_id, event_days, evidence_days, incident_days, lake_days, updated_at, updated_by)
				values ($1, $2, $3, $4, $5, now(), $6)
				on conflict (tenant_id) do update set
					event_days    = excluded.event_days,
					evidence_days = excluded.evidence_days,
					incident_days = excluded.incident_days,
					lake_days     = case when $7::boolean then excluded.lake_days
					                     else retention_settings.lake_days end,
					updated_at    = now(),
					updated_by    = excluded.updated_by
				returning tenant_id, event_days, evidence_days, incident_days, lake_days, updated_at, updated_by
			)
			select upserted.tenant_id, upserted.event_days, upserted.evidence_days,
			       upserted.incident_days, upserted.lake_days, upserted.updated_at, upserted.updated_by,
			       coalesce(u.email, '')
			from upserted
			left join users u on u.id = upserted.updated_by`,
		s.TenantID, s.EventDays, s.EvidenceDays, s.IncidentDays, lakeDays, s.UpdatedBy, lakeGiven,
	).Scan(&out.TenantID, &out.EventDays, &out.EvidenceDays, &out.IncidentDays, &out.LakeDays,
		&out.UpdatedAt, &out.UpdatedBy, &out.UpdatedByEmail)
	if err != nil {
		return RetentionSettings{}, fmt.Errorf("store: put retention settings: %w", err)
	}
	return out, nil
}

// AllRetentionSettings returns every tenant that has set its own, keyed by
// tenant.
//
// System-scoped: the sweep runs across tenants, and one query for the whole
// fleet beats one per tenant when the overwhelming majority are on defaults and
// have no row at all.
func (db *DB) AllRetentionSettings(ctx context.Context) (map[uuid.UUID]RetentionSettings, error) {
	out := map[uuid.UUID]RetentionSettings{}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id, event_days, evidence_days, incident_days, lake_days, updated_at, updated_by
			from retention_settings`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s RetentionSettings
			if err := rows.Scan(&s.TenantID, &s.EventDays, &s.EvidenceDays,
				&s.IncidentDays, &s.LakeDays, &s.UpdatedAt, &s.UpdatedBy); err != nil {
				return err
			}
			out[s.TenantID] = s
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list retention settings: %w", err)
	}
	return out, nil
}

// AllTenantIDs returns every tenant, for the sweeps that run fleet-wide.
//
// Soft-deleted tenants are included on purpose, which is why this is not called
// something with "active" in it. A tenant carrying deleted_at is the case where
// deleting its data matters most; filtering it out would leave exactly the
// records nobody is looking at any more sitting on disk forever.
func (db *DB) AllTenantIDs(ctx context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id from tenants order by id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list tenants: %w", err)
	}
	return out, nil
}

// # Deleting in batches
//
// Every purge below takes a limit and returns how many rows it touched, and the
// caller loops. One unbounded `delete from events where occurred_at < $1` on a
// table holding a year of a bank's endpoint activity is a single transaction
// holding locks over tens of millions of rows, a WAL spike, and an autovacuum
// bill that arrives during the working day. Batching turns it into work that can
// be paused between passes and interrupted by a shutdown without losing what it
// already did.
//
// `for update skip locked` inside the batch selection is what makes two replicas
// sweeping at once useful rather than merely safe: they take disjoint batches and
// both make progress, instead of one blocking on the other's row locks. This is
// the same reasoning as a work queue, and the sweep needs no lease for the same
// reason -- deleting a row that is already gone is not an error.

// PurgeEventsBefore deletes up to limit events older than cutoff.
func (db *DB) PurgeEventsBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			with doomed as (
				select id from events
				where tenant_id = $1 and occurred_at < $2
				order by occurred_at
				limit $3
				for update skip locked
			)
			delete from events where id in (select id from doomed)`,
			tenantID, cutoff, limit)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge events: %w", err)
	}
	return n, nil
}

// ExpireEvidenceBefore clears the evidence blob on up to limit events older than
// cutoff, leaving the rows themselves alone.
//
// An update, not a delete, and that is the point of having a separate and
// shorter window for it: the encrypted match evidence is the most sensitive
// thing stored, while the event row around it -- who, when, which channel, how
// many matches -- is what the reports and the risk history are built from. The
// two expire at different times because they are different in kind.
func (db *DB) ExpireEvidenceBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			with doomed as (
				select id from events
				where tenant_id = $1 and occurred_at < $2 and evidence is not null
				order by occurred_at
				limit $3
				for update skip locked
			)
			update events set evidence = null where id in (select id from doomed)`,
			tenantID, cutoff, limit)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: expire evidence: %w", err)
	}
	return n, nil
}

// PurgeIncidentsBefore deletes up to limit incidents last seen before cutoff.
//
// This takes the incident's notes with it, by cascade. That is correct -- the
// whole record is expiring, and leaving orphaned notes about an incident nobody
// can look up is worse than deleting them -- but it is worth being explicit
// about, because incident_notes is otherwise append-only by grant and this is
// the one path that removes one. The grant stops a handler from deleting a note;
// it was never meant to make an expired investigation immortal.
//
// Matched on last_seen rather than created_at: an incident that was still
// collecting events last month is a month old, not as old as its first
// sighting.
//
// Two guards in the query, not the service, so they hold even if a caller
// forgets them: an OPEN incident (status not resolved) is never a deletion
// candidate -- an investigation that is still being worked is not something a
// retention clock may finish -- and no incident is deleted while a legal hold
// is in force for the tenant, whatever its status. The service still checks the
// hold too, for its log line, but the database is the guarantee.
func (db *DB) PurgeIncidentsBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			with doomed as (
				select id from incidents
				where tenant_id = $1
				  and last_seen < $2
				  and status = 'resolved'
				  and not exists (select 1 from legal_holds lh where lh.tenant_id = $1)
				order by last_seen
				limit $3
				for update skip locked
			)
			delete from incidents where id in (select id from doomed)`,
			tenantID, cutoff, limit)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge incidents: %w", err)
	}
	return n, nil
}

// LegalHold is one tenant's active hold on incident deletion.
type LegalHold struct {
	TenantID uuid.UUID
	HeldAt   time.Time
	HeldBy   *uuid.UUID
	Reason   string
}

// SetLegalHold freezes the tenant's incident deletion: while a hold is in
// force PurgeIncidentsBefore matches no row at all, and the incident window
// stops being meaningful to the sweep. One hold per tenant (the table's
// unique key); setting one while another is in force refreshes it in place
// rather than stacking a second.
func (db *DB) SetLegalHold(ctx context.Context, tenantID, heldBy uuid.UUID, reason string) (LegalHold, error) {
	var out LegalHold
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into legal_holds (tenant_id, held_by, reason)
			values ($1, $2, $3)
			on conflict (tenant_id) do update
				set held_by = excluded.held_by, reason = excluded.reason, held_at = now()`,
			tenantID, nullUUIDPtr(heldBy), reason)
		if err != nil {
			return err
		}
		return db.readLegalHold(ctx, tx, tenantID, &out)
	})
	if err != nil {
		return LegalHold{}, fmt.Errorf("store: set legal hold: %w", err)
	}
	return out, nil
}

// ReleaseLegalHold lifts the tenant's hold; a no-op when there is none.
func (db *DB) ReleaseLegalHold(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var removed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from legal_holds where tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		removed = tag.RowsAffected() > 0
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: release legal hold: %w", err)
	}
	return removed, nil
}

// GetLegalHold returns the tenant's active hold, or ErrNoLegalHold.
var ErrNoLegalHold = errors.New("store: no legal hold in force")

func (db *DB) GetLegalHold(ctx context.Context, tenantID uuid.UUID) (LegalHold, error) {
	var out LegalHold
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.readLegalHold(ctx, tx, tenantID, &out)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return LegalHold{}, ErrNoLegalHold
	}
	if err != nil {
		return LegalHold{}, fmt.Errorf("store: read legal hold: %w", err)
	}
	return out, nil
}

func (db *DB) readLegalHold(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, out *LegalHold) error {
	return tx.QueryRow(ctx,
		`select held_at, held_by, reason from legal_holds where tenant_id = $1`, tenantID,
	).Scan(&out.HeldAt, &out.HeldBy, &out.Reason)
}

// nullUUIDPtr is the inverse of the way the tenant id is passed: a zero
// holder means the hold was set by a role, not a named user, and is stored
// as null rather than an all-zero uuid that would fail the users reference.
func nullUUIDPtr(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// OldestIncidentAge returns how old the tenant's oldest incident is, or zero if
// it has none. The compliance probe's counterpart to OldestEventAge.
func (db *DB) OldestIncidentAge(ctx context.Context, tenantID uuid.UUID) (time.Duration, error) {
	var oldest *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select min(last_seen) from incidents`).Scan(&oldest)
	})
	if err != nil {
		return 0, fmt.Errorf("store: oldest incident: %w", err)
	}
	if oldest == nil {
		return 0, nil
	}
	return time.Since(*oldest), nil
}

// OldestEvidenceAge returns how old the tenant's oldest retained match evidence
// is, or zero if it holds none.
//
// Separate from OldestEventAge because the two windows are separate, and because
// this is the one a compliance officer is asked about: "how long do you keep the
// actual matched text" has a different answer from "how long do you keep the
// record that a match happened".
func (db *DB) OldestEvidenceAge(ctx context.Context, tenantID uuid.UUID) (time.Duration, error) {
	var oldest *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select min(occurred_at) from events where evidence is not null`).Scan(&oldest)
	})
	if err != nil {
		return 0, fmt.Errorf("store: oldest evidence: %w", err)
	}
	if oldest == nil {
		return 0, nil
	}
	return time.Since(*oldest), nil
}
