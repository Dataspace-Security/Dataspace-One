package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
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
	// ActivityDays is the activity-log archive window (0641). Zero, like
	// LakeDays, only on a value not read from the database.
	ActivityDays int `json:"activity_days"`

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

// DefaultActivityDays is the shipped activity-archive window (0641), the
// column's default, kept here for the same reason as DefaultLakeDays.
const DefaultActivityDays = 365

// ErrNoRetentionSettings means the tenant has never set any. The caller supplies
// the defaults; this package does not invent them.
var ErrNoRetentionSettings = errors.New("store: tenant has no retention settings")

// RetentionSettingsFor reads one tenant's settings, or ErrNoRetentionSettings.
func (db *DB) RetentionSettingsFor(ctx context.Context, tenantID uuid.UUID) (RetentionSettings, error) {
	var s RetentionSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select rs.tenant_id, rs.event_days, rs.evidence_days, rs.incident_days, rs.lake_days,
			       rs.activity_days, rs.updated_at, rs.updated_by, coalesce(u.email, '')
			from retention_settings rs
			left join users u on u.id = rs.updated_by`,
		).Scan(&s.TenantID, &s.EventDays, &s.EvidenceDays, &s.IncidentDays, &s.LakeDays,
			&s.ActivityDays, &s.UpdatedAt, &s.UpdatedBy, &s.UpdatedByEmail)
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
	activityDays, activityGiven := s.ActivityDays, s.ActivityDays != 0
	if !activityGiven {
		activityDays = DefaultActivityDays
	}

	err := tx.QueryRow(ctx, `
			with upserted as (
				insert into retention_settings
					(tenant_id, event_days, evidence_days, incident_days, lake_days, activity_days,
					 updated_at, updated_by)
				values ($1, $2, $3, $4, $5, $8, now(), $6)
				on conflict (tenant_id) do update set
					event_days    = excluded.event_days,
					evidence_days = excluded.evidence_days,
					incident_days = excluded.incident_days,
					lake_days     = case when $7::boolean then excluded.lake_days
					                     else retention_settings.lake_days end,
					activity_days = case when $9::boolean then excluded.activity_days
					                     else retention_settings.activity_days end,
					updated_at    = now(),
					updated_by    = excluded.updated_by
				returning tenant_id, event_days, evidence_days, incident_days, lake_days, activity_days,
				          updated_at, updated_by
			)
			select upserted.tenant_id, upserted.event_days, upserted.evidence_days,
			       upserted.incident_days, upserted.lake_days, upserted.activity_days,
			       upserted.updated_at, upserted.updated_by,
			       coalesce(u.email, '')
			from upserted
			left join users u on u.id = upserted.updated_by`,
		s.TenantID, s.EventDays, s.EvidenceDays, s.IncidentDays, lakeDays, s.UpdatedBy, lakeGiven,
		activityDays, activityGiven,
	).Scan(&out.TenantID, &out.EventDays, &out.EvidenceDays, &out.IncidentDays, &out.LakeDays,
		&out.ActivityDays, &out.UpdatedAt, &out.UpdatedBy, &out.UpdatedByEmail)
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
			select tenant_id, event_days, evidence_days, incident_days, lake_days, activity_days,
			       updated_at, updated_by
			from retention_settings`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s RetentionSettings
			if err := rows.Scan(&s.TenantID, &s.EventDays, &s.EvidenceDays,
				&s.IncidentDays, &s.LakeDays, &s.ActivityDays, &s.UpdatedAt, &s.UpdatedBy); err != nil {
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

// # What no purge may take
//
// A legal hold (0120) and an open investigation both outrank the retention
// clock, and the guarantee is in the SQL of every purge path, not in the
// sweeper that calls them: a caller that forgets to check the hold cannot get
// round it.
//
//   - While the tenant has a legal hold in force, none of PurgeEventsBefore,
//     ExpireEvidenceBefore, PurgeEmployeeReportsBefore or PurgeIncidentsBefore
//     touches a row of that tenant. The hold is on the tenant's record as a
//     whole: an incident kept without the events behind it is a case nobody
//     can reconstruct.
//   - An event behind an OPEN incident (events.incident_id naming one whose
//     status is neither 'resolved' nor 'closed') is never purged, never has its evidence
//     expired, and the employee report on it is kept. The investigation is
//     still reading them.
//
// The partition drop (EventPartitionHasLiveRows, DropEventPartition) holds the
// same line: a partition that holds one protected event is not dropped.

// eventIsProtected is the per-row form of the rule above, over an events row
// aliased e. Correlated on e.tenant_id so it works across tenants (the
// partition paths); the per-tenant purges use the cheaper $1 form.
//
// A hold protects the row when it covers the whole workspace, or when it is
// scoped (0214) and names the person the event is recorded under or the
// device it came from.
const eventIsProtected = `(exists (select 1 from legal_holds lh where lh.tenant_id = e.tenant_id
	           and ` + holdCoversEvent + `)
	or exists (select 1 from incidents i
	           where i.tenant_id = e.tenant_id and i.id = e.incident_id and i.status not in ('resolved', 'closed')))`

// holdCoversEvent says a legal_holds row lh covers an events row e: the whole
// workspace, or a scoped hold naming the person (by actor_user or, for a
// mail check whose sender was not verified, unverified_mailbox) or the device.
const holdCoversEvent = `(lh.scope = 'workspace'
	or lower(e.actor_user) = any(lh.people)
	or lower(e.unverified_mailbox) = any(lh.people)
	or e.device_id = any(lh.device_ids))`

// eventNotHeld is the hold guard over an events (or events_archive) row
// aliased e, for a purge scoped to the tenant bound as $1.
const eventNotHeld = `not exists (select 1 from legal_holds lh where lh.tenant_id = $1
	          and ` + holdCoversEvent + `)`

// incidentNotHeld is the hold guard over an unaliased incidents row: the
// whole workspace, or a scoped hold naming the person (user_ref) or device.
const incidentNotHeld = `not exists (select 1 from legal_holds lh where lh.tenant_id = $1
	          and (lh.scope = 'workspace'
	               or lower(incidents.user_ref) = any(lh.people)
	               or incidents.device_id = any(lh.device_ids)))`

// reportNotHeld is the hold guard over a false_positive_reports row aliased
// f: the whole workspace, a scoped hold naming its device, or one naming the
// person the event it is about is recorded under (live table or archive).
const reportNotHeld = `not exists (select 1 from legal_holds lh where lh.tenant_id = $1
	          and (lh.scope = 'workspace'
	               or f.device_id = any(lh.device_ids)
	               or exists (select 1 from (
	                       select e.tenant_id, e.event_id, e.device_id, e.actor_user, e.unverified_mailbox from events e
	                       union all
	                       select e.tenant_id, e.event_id, e.device_id, e.actor_user, e.unverified_mailbox from events_archive e
	                   ) e
	                   where e.tenant_id = f.tenant_id and e.event_id = f.event_id
	                     and e.device_id = f.device_id
	                     and (lower(e.actor_user) = any(lh.people)
	                          or lower(e.unverified_mailbox) = any(lh.people)))))`

// eventNotBehindOpenIncident is the open-investigation guard over an events
// row aliased e.
const eventNotBehindOpenIncident = `not exists (select 1 from incidents i
	          where i.tenant_id = e.tenant_id and i.id = e.incident_id and i.status not in ('resolved', 'closed'))`

// PurgeEventsBefore deletes up to limit events older than cutoff. It deletes
// nothing while the tenant has a legal hold, and never an event behind an open
// incident; see "What no purge may take" above.
func (db *DB) PurgeEventsBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select e.id from events e
			where e.tenant_id = $1 and e.occurred_at < $2
			  and `+eventNotHeld+`
			  and `+eventNotBehindOpenIncident+`
			order by e.occurred_at
			limit $3
			for update of e skip locked`,
			tenantID, cutoff, limit)
		if err != nil {
			return err
		}
		ids := make([]uuid.UUID, 0, limit)
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if err := deleteTranscriptsForEvents(ctx, tx, tenantID, ids); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		tag, err := tx.Exec(ctx, `delete from events where id = any($1)`, ids)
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

// PurgeProtectedEventsArchiveBefore deletes up to limit rows of
// events_archive that no longer need keeping: older than cutoff, and no
// longer protected -- a tenant whose hold was released, or an event whose
// incident was since resolved. 0133's archiving drop is what keeps a
// protected row's month from being dropped, but the archive is a partition
// like any other, and retention has to reach it too: a hold that outlives
// the event window would otherwise pin a copy of that month forever.
//
// The guards are the mirror image of PurgeEventsBefore's: no row of a tenant
// under a hold, and no row behind an open incident -- the two rules "what no
// purge may take", re-asserted on the copy in case the original's fate
// changed while it was archived. Rows whose protection is gone are expired
// exactly like the rows they were copied out of, oldest first, in batches.
func (db *DB) PurgeProtectedEventsArchiveBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select e.id from events_archive e
			where e.tenant_id = $1 and e.occurred_at < $2
			  and `+eventNotHeld+`
			  and `+eventNotBehindOpenIncident+`
			order by e.occurred_at
			limit $3
			for update of e skip locked`,
			tenantID, cutoff, limit)
		if err != nil {
			return err
		}
		ids := make([]uuid.UUID, 0, limit)
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if err := deleteTranscriptsForEvents(ctx, tx, tenantID, ids); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		tag, err := tx.Exec(ctx, `delete from events_archive where id = any($1)`, ids)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge protected event archive: %w", err)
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
//
// The same two guards as PurgeEventsBefore: nothing while a legal hold is in
// force, and never the evidence behind an open incident -- the matched content
// is what the analyst working the case has to look at.
func (db *DB) ExpireEvidenceBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			with doomed as (
				select e.id from events e
				where e.tenant_id = $1 and e.occurred_at < $2 and e.evidence is not null
				  and `+eventNotHeld+`
				  and `+eventNotBehindOpenIncident+`
				order by e.occurred_at
				limit $3
				for update of e skip locked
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
				  and status in ('resolved', 'closed')
				  and `+incidentNotHeld+`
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

// LegalHold is one tenant's active hold. While it is in force no retention
// purge deletes anything of the tenant's (events, evidence, employee reports,
// incidents and their notes), and a DSAR erasure request erases nothing of
// the person's -- it records what it kept -- until a new request after the
// hold is released; see EraseSubjectDataBy.
type LegalHold struct {
	TenantID uuid.UUID  `json:"-"`
	HeldAt   time.Time  `json:"held_at"`
	HeldBy   *uuid.UUID `json:"held_by,omitempty"`
	// Resolved from HeldBy the same way RetentionSettings.UpdatedByEmail is:
	// "who froze deletion" is the question, not "which uuid". Empty when the
	// hold was set by a role rather than a named user, or the account has
	// since been deleted (held_by is then null by the foreign key).
	HeldByEmail string `json:"held_by_email,omitempty"`
	Reason      string `json:"reason"`

	// Scope is "workspace" (everything, the default) or "scoped" (0214):
	// only the named people -- by the lower-cased address their events and
	// incidents are recorded under -- and devices. Either scope keeps the
	// log lake whole, whose objects are not per person.
	Scope     string      `json:"scope"`
	People    []string    `json:"people"`
	DeviceIDs []uuid.UUID `json:"device_ids"`
}

// Legal hold scopes.
const (
	LegalHoldWorkspace = "workspace"
	LegalHoldScoped    = "scoped"
)

// LegalHoldScope is what a hold covers when it is set.
type LegalHoldScope struct {
	Scope     string
	People    []string
	DeviceIDs []uuid.UUID
}

// CoversPerson reports whether the hold covers a person, by address.
func (h LegalHold) CoversPerson(identifier string) bool {
	if h.Scope != LegalHoldScoped {
		return true
	}
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	for _, p := range h.People {
		if p == identifier {
			return true
		}
	}
	return false
}

// SetLegalHold freezes the tenant's retention deletion: while a hold is in
// force every purge (see "What no purge may take") matches no row at all, and
// the retention windows stop being meaningful to the sweep; DSAR erasure
// erases nothing either (EraseSubjectDataBy). One hold per tenant (the table's
// unique key); setting one while another is in force refreshes it in place
// rather than stacking a second.
//
// ReleaseLegalHold only removes the row: nothing an erasure request kept is
// erased by the release. A new erasure request after it erases as usual.
func (db *DB) SetLegalHold(ctx context.Context, tenantID, heldBy uuid.UUID, reason string) (LegalHold, error) {
	return db.SetScopedLegalHold(ctx, tenantID, heldBy, reason, LegalHoldScope{Scope: LegalHoldWorkspace})
}

// SetScopedLegalHold is SetLegalHold with a scope (0214): the whole
// workspace, or only the named people and devices. People are stored
// lower-cased and de-duplicated; a scoped hold must name at least one person
// or device (the table refuses one that names nobody).
func (db *DB) SetScopedLegalHold(ctx context.Context, tenantID, heldBy uuid.UUID, reason string, scope LegalHoldScope) (LegalHold, error) {
	if scope.Scope == "" {
		scope.Scope = LegalHoldWorkspace
	}
	people := []string{}
	devices := []uuid.UUID{}
	if scope.Scope == LegalHoldScoped {
		seen := map[string]bool{}
		for _, p := range scope.People {
			p = strings.ToLower(strings.TrimSpace(p))
			if p != "" && !seen[p] {
				seen[p] = true
				people = append(people, p)
			}
		}
		seenD := map[uuid.UUID]bool{}
		for _, d := range scope.DeviceIDs {
			if d != uuid.Nil && !seenD[d] {
				seenD[d] = true
				devices = append(devices, d)
			}
		}
	}
	var out LegalHold
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into legal_holds (tenant_id, held_by, reason, scope, people, device_ids)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id) do update
				set held_by = excluded.held_by, reason = excluded.reason, held_at = now(),
				    scope = excluded.scope, people = excluded.people, device_ids = excluded.device_ids`,
			tenantID, nullUUIDPtr(heldBy), reason, scope.Scope, people, devices)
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
	out.TenantID = tenantID
	return tx.QueryRow(ctx, `
		select lh.held_at, lh.held_by, coalesce(u.email, ''), lh.reason,
		       lh.scope, lh.people, lh.device_ids
		from legal_holds lh
		left join users u on u.tenant_id = lh.tenant_id and u.id = lh.held_by
		where lh.tenant_id = $1`, tenantID,
	).Scan(&out.HeldAt, &out.HeldBy, &out.HeldByEmail, &out.Reason,
		&out.Scope, &out.People, &out.DeviceIDs)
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

// RetentionImpactCap bounds each count RetentionImpact takes. The preview is
// "roughly how much goes", read before a save; counting every row of a bank's
// year of events to say "at least a million" would make the confirm dialog
// wait on a full scan.
const RetentionImpactCap = 1_000_000

// RetentionImpactQuery names the cutoffs to count at. A zero time skips that
// class (its window is not getting shorter).
type RetentionImpactQuery struct {
	EventsBefore    time.Time
	EvidenceBefore  time.Time
	IncidentsBefore time.Time
}

// RetentionImpactCounts is how many rows the next sweep would delete
// (events, incidents) or clear (evidence) at the cutoffs asked about, each
// stopping at RetentionImpactCap.
type RetentionImpactCounts struct {
	Events    int64
	Evidence  int64
	Incidents int64
}

// RetentionImpact counts what the purges above would take at the given
// cutoffs, with the same guards: nothing a legal hold covers, and nothing
// behind an open incident. It deletes nothing. RET-1: the console's confirm
// before a retention window is shortened.
func (db *DB) RetentionImpact(ctx context.Context, tenantID uuid.UUID, q RetentionImpactQuery) (RetentionImpactCounts, error) {
	var out RetentionImpactCounts
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		count := func(sql string, cutoff time.Time, dst *int64) error {
			if cutoff.IsZero() {
				return nil
			}
			return tx.QueryRow(ctx, `select count(*) from (`+sql+` limit $3) x`,
				tenantID, cutoff, RetentionImpactCap).Scan(dst)
		}
		if err := count(`select 1 from events e
				where e.tenant_id = $1 and e.occurred_at < $2
				  and `+eventNotHeld+`
				  and `+eventNotBehindOpenIncident, q.EventsBefore, &out.Events); err != nil {
			return err
		}
		if err := count(`select 1 from events e
				where e.tenant_id = $1 and e.occurred_at < $2 and e.evidence is not null
				  and `+eventNotHeld+`
				  and `+eventNotBehindOpenIncident, q.EvidenceBefore, &out.Evidence); err != nil {
			return err
		}
		return count(`select 1 from incidents
				where tenant_id = $1 and last_seen < $2 and status in ('resolved', 'closed')
				  and `+incidentNotHeld, q.IncidentsBefore, &out.Incidents)
	})
	if err != nil {
		return RetentionImpactCounts{}, fmt.Errorf("store: retention impact: %w", err)
	}
	return out, nil
}
