package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Cloud and database connectors (0500). internal/server/connectors does the
// reading; this is their records, the schedule's lease, and the findings
// they put into discovery_findings.

var (
	ErrNoConnector        = errors.New("store: no such connector")
	ErrConnectorNameTaken = errors.New("store: a connector with that name exists")
	ErrNoConnectorFinding = errors.New("store: no such connector finding")
)

// Connector health, as the console shows it.
const (
	ConnectorPending  = "pending"
	ConnectorOK       = "ok"
	ConnectorDegraded = "degraded"
	ConnectorFailing  = "failing"
)

// Connector is one configured cloud or database source.
type Connector struct {
	ID       uuid.UUID       `json:"id"`
	TenantID uuid.UUID       `json:"-"`
	Kind     string          `json:"kind"`
	Name     string          `json:"name"`
	Config   json.RawMessage `json:"config"`
	// SecretSealed never leaves the server. The console writes a credential
	// and never reads one back.
	SecretSealed []byte `json:"-"`

	Enabled         bool `json:"enabled"`
	Remediate       bool `json:"remediate"`
	IntervalMinutes int  `json:"interval_minutes"`
	StaleDays       int  `json:"stale_days"`

	// Cursor is the providers' change cursors. Not shown: a Graph delta link
	// is a resumable read of the tenant's drives.
	Cursor json.RawMessage `json:"-"`

	NextRunAt           time.Time  `json:"next_run_at"`
	BackoffUntil        *time.Time `json:"backoff_until,omitempty"`
	Health              string     `json:"health"`
	LastSyncAt          *time.Time `json:"last_sync_at,omitempty"`
	LastSuccessAt       *time.Time `json:"last_success_at,omitempty"`
	LastError           string     `json:"last_error,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	ItemsSeen           int64      `json:"items_seen"`
	ItemsInspected      int64      `json:"items_inspected"`
	ItemErrors          int        `json:"item_errors"`
	// ItemsSkipped is how many items the last sync listed but could not read
	// (not counted as inspected), and SkipReasons how many for each reason.
	ItemsSkipped int            `json:"items_skipped"`
	SkipReasons  map[string]int `json:"skip_reasons"`
	CreatedAt    time.Time      `json:"created_at"`

	// Findings is how many findings the connector has now (list only).
	Findings int `json:"findings"`
}

const connectorColumns = `c.id, c.tenant_id, c.kind, c.name, c.config, c.secret_sealed, c.enabled, c.remediate,
	c.interval_minutes, c.stale_days, c.cursor, c.next_run_at, c.backoff_until, c.health,
	c.last_sync_at, c.last_success_at, coalesce(c.last_error, ''), c.consecutive_failures,
	c.items_seen, c.items_inspected, c.item_errors, c.items_skipped, c.skip_reasons, c.created_at`

func scanConnector(row pgx.Row, extra ...any) (Connector, error) {
	var c Connector
	dest := []any{&c.ID, &c.TenantID, &c.Kind, &c.Name, &c.Config, &c.SecretSealed, &c.Enabled, &c.Remediate,
		&c.IntervalMinutes, &c.StaleDays, &c.Cursor, &c.NextRunAt, &c.BackoffUntil, &c.Health,
		&c.LastSyncAt, &c.LastSuccessAt, &c.LastError, &c.ConsecutiveFailures,
		&c.ItemsSeen, &c.ItemsInspected, &c.ItemErrors, &c.ItemsSkipped, &c.SkipReasons, &c.CreatedAt}
	dest = append(dest, extra...)
	err := row.Scan(dest...)
	return c, err
}

// CreateConnector saves a new connector. It is due at once, so the first
// sync starts on the worker's next pass.
func (db *DB) CreateConnector(ctx context.Context, c Connector, by *uuid.UUID) (Connector, error) {
	if len(c.Config) == 0 {
		c.Config = json.RawMessage(`{}`)
	}
	var out Connector
	err := db.InTenant(ctx, c.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanConnector(tx.QueryRow(ctx, `
			insert into cloud_connectors as c
				(id, tenant_id, kind, name, config, secret_sealed, enabled, remediate,
				 interval_minutes, stale_days, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			returning `+connectorColumns,
			NewID(), c.TenantID, c.Kind, c.Name, c.Config, c.SecretSealed, c.Enabled, c.Remediate,
			c.IntervalMinutes, c.StaleDays, by))
		return err
	})
	if isUniqueViolation(err) {
		return Connector{}, ErrConnectorNameTaken
	}
	if err != nil {
		return Connector{}, fmt.Errorf("store: create connector: %w", err)
	}
	return out, nil
}

// ConnectorUpdate is what the console may change. A nil secret keeps the
// stored one, so an edit does not need the credential typed again.
type ConnectorUpdate struct {
	Name            string
	Config          json.RawMessage
	SecretSealed    []byte
	Enabled         bool
	Remediate       bool
	IntervalMinutes int
	StaleDays       int
}

// UpdateConnector changes a connector's settings. A change of settings or
// credential drops the change cursors: the scope may have moved, and the
// next sync lists everything again rather than trusting cursors taken under
// different settings.
func (db *DB) UpdateConnector(ctx context.Context, tenantID, id uuid.UUID, u ConnectorUpdate) (Connector, error) {
	var out Connector
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanConnector(tx.QueryRow(ctx, `
			update cloud_connectors as c
			set name = $2,
			    cursor = case when c.config = $3::jsonb and $4::bytea is null then c.cursor else '{}'::jsonb end,
			    next_run_at = case when c.config = $3::jsonb and $4::bytea is null then c.next_run_at else now() end,
			    config = $3,
			    secret_sealed = coalesce($4, c.secret_sealed),
			    enabled = $5, remediate = $6, interval_minutes = $7, stale_days = $8,
			    -- New settings deserve a fresh try, not the old failure's backoff.
			    backoff_until = case when c.config = $3::jsonb and $4::bytea is null then c.backoff_until else null end
			where c.id = $1
			returning `+connectorColumns,
			id, u.Name, u.Config, u.SecretSealed, u.Enabled, u.Remediate, u.IntervalMinutes, u.StaleDays))
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Connector{}, ErrNoConnector
	case isUniqueViolation(err):
		return Connector{}, ErrConnectorNameTaken
	case err != nil:
		return Connector{}, fmt.Errorf("store: update connector: %w", err)
	}
	return out, nil
}

// GetConnector reads one, with its sealed secret, for the caller to open.
func (db *DB) GetConnector(ctx context.Context, tenantID, id uuid.UUID) (Connector, error) {
	var out Connector
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanConnector(tx.QueryRow(ctx, `select `+connectorColumns+` from cloud_connectors c where c.id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Connector{}, ErrNoConnector
	}
	return out, err
}

// ListConnectors is the console's list, with each one's finding count.
func (db *DB) ListConnectors(ctx context.Context, tenantID uuid.UUID) ([]Connector, error) {
	var out []Connector
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+connectorColumns+`,
			       (select count(*) from discovery_findings f where f.connector_id = c.id)
			from cloud_connectors c order by c.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n int
			c, err := scanConnector(rows, &n)
			if err != nil {
				return err
			}
			c.Findings = n
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteConnector removes a connector, and with it (by cascade) its findings
// and action history. The provider is not touched.
func (db *DB) DeleteConnector(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from cloud_connectors where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoConnector
		}
		return nil
	})
}

// RequestConnectorSync makes a connector due now. A provider's Retry-After
// still holds: backoff_until is left alone, because asking again sooner than
// the provider said is how an app registration gets throttled harder.
func (db *DB) RequestConnectorSync(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update cloud_connectors set next_run_at = now() where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoConnector
		}
		return nil
	})
}

// DueConnectors lists enabled connectors whose next run has come and which
// are neither backing off nor leased, across every tenant, oldest due
// first. System-scoped: the worker serves all tenants.
func (db *DB) DueConnectors(ctx context.Context, now time.Time, limit int) ([]Connector, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []Connector
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+connectorColumns+`
			from cloud_connectors c
			where c.enabled and c.next_run_at <= $1
			  and (c.backoff_until is null or c.backoff_until <= $1)
			  and (c.leased_until is null or c.leased_until < $1)
			order by c.next_run_at
			limit $2`, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanConnector(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// LeaseConnector claims a connector for one sync, or reports that another
// replica holds it (ok false, not an error). The same conditional UPDATE as
// LeaseSIEMDestination; it also re-checks that the connector is still due
// and not backing off, since the list it came from may be a moment old. The
// row returned is the one the lease was taken on, with the current cursor.
func (db *DB) LeaseConnector(ctx context.Context, tenantID, id uuid.UUID, holder string, ttl time.Duration) (bool, Connector, error) {
	var out Connector
	ok := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		c, err := scanConnector(tx.QueryRow(ctx, `
			update cloud_connectors as c
			set leased_until = now() + $3::interval, leased_by = $2
			where c.id = $1 and c.enabled
			  and c.next_run_at <= now()
			  and (c.backoff_until is null or c.backoff_until <= now())
			  and (c.leased_until is null or c.leased_until < now() or c.leased_by = $2)
			returning `+connectorColumns, id, holder, ttl.String()))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out, ok = c, true
		return nil
	})
	return ok, out, err
}

// SaveConnectorCursor stores progress mid-sync, while the lease is held: a
// sync that dies after this resumes from here rather than from the start.
// Refused (false) when the lease has passed to someone else.
func (db *DB) SaveConnectorCursor(ctx context.Context, tenantID, id uuid.UUID, holder string, cursor json.RawMessage) (bool, error) {
	ok := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update cloud_connectors set cursor = $3
			where id = $1 and leased_by = $2 and leased_until > now()`, id, holder, cursor)
		ok = err == nil && tag.RowsAffected() == 1
		return err
	})
	return ok, err
}

// SyncOutcome is how one sync ended.
type SyncOutcome struct {
	// Cursor replaces the stored cursors when non-nil.
	Cursor json.RawMessage
	// Err is the failure, '' for a sync that finished. A failure keeps the
	// cursors it was given (or Cursor, when the sync saved progress).
	Err string
	// BackoffUntil is when the connector may run again after a failure or a
	// provider's Retry-After; nil for none.
	BackoffUntil *time.Time
	NextRunAt    time.Time
	Seen         int
	Inspected    int
	ItemErrors   int
	// Skipped counts items listed but not readable, by reason.
	Skipped map[string]int
	// Partial is a sync that stopped at its budget: ok so far, more to do.
	Partial bool
}

// FinishConnectorSync records a sync's outcome and drops the lease. Only the
// lease holder may finish; a holder whose lease ran out gets false and its
// outcome is dropped, since another replica has the connector now.
func (db *DB) FinishConnectorSync(ctx context.Context, tenantID, id uuid.UUID, holder string, o SyncOutcome) (bool, error) {
	ok := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var tag pgconn.CommandTag
		var err error
		if o.Err == "" {
			skipped := 0
			for _, n := range o.Skipped {
				skipped += n
			}
			reasons := o.Skipped
			if reasons == nil {
				reasons = map[string]int{}
			}
			health := ConnectorOK
			if o.ItemErrors > 0 {
				health = ConnectorDegraded
			}
			tag, err = tx.Exec(ctx, `
				update cloud_connectors
				set cursor = coalesce($3, cursor), next_run_at = $4, backoff_until = $5,
				    last_sync_at = now(), last_success_at = now(), last_error = null,
				    consecutive_failures = 0, health = $6,
				    items_seen = $7, items_inspected = $8, item_errors = $9,
				    items_skipped = $10, skip_reasons = $11,
				    leased_by = null, leased_until = null
				where id = $1 and leased_by = $2`,
				id, holder, nullJSON(o.Cursor), o.NextRunAt, o.BackoffUntil, health,
				o.Seen, o.Inspected, o.ItemErrors, skipped, reasons)
		} else {
			tag, err = tx.Exec(ctx, `
				update cloud_connectors
				set cursor = coalesce($3, cursor), next_run_at = $4, backoff_until = $5,
				    last_sync_at = now(), last_error = $6,
				    consecutive_failures = consecutive_failures + 1,
				    health = case when consecutive_failures + 1 >= 3 then 'failing' else 'degraded' end,
				    leased_by = null, leased_until = null
				where id = $1 and leased_by = $2`,
				id, holder, nullJSON(o.Cursor), o.NextRunAt, o.BackoffUntil, clip(o.Err, 500))
		}
		ok = err == nil && tag.RowsAffected() == 1
		return err
	})
	return ok, err
}

// ReleaseConnector drops a lease without recording anything (a sync that
// could not start). Best-effort: expiry is what makes the scheme correct.
func (db *DB) ReleaseConnector(ctx context.Context, tenantID, id uuid.UUID, holder string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update cloud_connectors set leased_by = null, leased_until = null
			where id = $1 and leased_by = $2`, id, holder)
		return err
	})
}

func nullJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return []byte(b)
}

// ConnectorFinding is a finding from a connector: a file in a cloud drive or
// a sampled database column.
type ConnectorFinding struct {
	ID            uuid.UUID       `json:"id"`
	ConnectorID   uuid.UUID       `json:"connector_id"`
	ConnectorName string          `json:"connector_name,omitempty"`
	Kind          string          `json:"kind,omitempty"`
	ItemRef       string          `json:"item_ref"`
	Path          string          `json:"path"`
	WebURL        string          `json:"web_url,omitempty"`
	SizeBytes     int64           `json:"size_bytes"`
	ModifiedAt    *time.Time      `json:"modified_at,omitempty"`
	Label         string          `json:"label"`
	Matches       json.RawMessage `json:"matches"`
	Datasets      json.RawMessage `json:"datasets"`
	Truncated     bool            `json:"truncated"`
	Owner         string          `json:"owner,omitempty"`
	Exposure      string          `json:"exposure"`
	Sharing       json.RawMessage `json:"sharing"`
	ContentHash   string          `json:"content_hash,omitempty"`
	Version       string          `json:"-"`
	FirstSeen     time.Time       `json:"first_seen"`
	LastSeen      time.Time       `json:"last_seen"`
	// Stale: not modified in the connector's stale_days. Duplicates: how
	// many other findings (from any connector) have the same content hash.
	Stale      bool `json:"stale"`
	Duplicates int  `json:"duplicates"`
}

// UpsertConnectorFindings records a sync's findings, on (connector,
// item_ref), keeping first_seen.
func (db *DB) UpsertConnectorFindings(ctx context.Context, tenantID, connectorID uuid.UUID, generation string, in []ConnectorFinding) error {
	if len(in) == 0 {
		return nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, f := range in {
			if f.Matches == nil {
				f.Matches = json.RawMessage(`{}`)
			}
			if f.Datasets == nil {
				f.Datasets = json.RawMessage(`[]`)
			}
			if f.Sharing == nil {
				f.Sharing = json.RawMessage(`[]`)
			}
			batch.Queue(`
				insert into discovery_findings
					(id, tenant_id, source, connector_id, item_ref, path, size_bytes, modified_at,
					 label, matches, datasets, fingerprints, truncated, generation,
					 owner, exposure, sharing, content_hash, version, web_url)
				values ($1, $2, 'connector', $3, $4, $5, $6, $7, $8, $9, $10, '[]', $11, $12,
				        $13, $14, $15, $16, $17, $18)
				on conflict (tenant_id, connector_id, item_ref) where connector_id is not null do update
				set path = excluded.path, size_bytes = excluded.size_bytes,
				    modified_at = excluded.modified_at, label = excluded.label,
				    matches = excluded.matches, datasets = excluded.datasets,
				    truncated = excluded.truncated, generation = excluded.generation,
				    owner = excluded.owner, exposure = excluded.exposure, sharing = excluded.sharing,
				    content_hash = excluded.content_hash, version = excluded.version,
				    web_url = excluded.web_url, last_seen = now()`,
				NewID(), tenantID, connectorID, f.ItemRef, clip(f.Path, 2000), f.SizeBytes, f.ModifiedAt,
				f.Label, f.Matches, f.Datasets, f.Truncated, generation,
				clip(f.Owner, 320), f.Exposure, f.Sharing, f.ContentHash, clip(f.Version, 200), clip(f.WebURL, 2000))
		}
		res := tx.SendBatch(ctx, batch)
		for range in {
			if _, err := res.Exec(); err != nil {
				res.Close()
				return fmt.Errorf("store: upsert connector findings: %w", err)
			}
		}
		return res.Close()
	})
}

// DeleteConnectorFindings removes the findings for items the provider says
// were deleted, or that no longer hold anything sensitive.
func (db *DB) DeleteConnectorFindings(ctx context.Context, tenantID, connectorID uuid.UUID, refs []string) (int, error) {
	if len(refs) == 0 {
		return 0, nil
	}
	n := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from discovery_findings where connector_id = $1 and item_ref = any($2)`,
			connectorID, refs)
		n = int(tag.RowsAffected())
		return err
	})
	return n, err
}

// DeleteConnectorFindingsUnder removes the findings under a deleted folder
// (item refs that start with prefix and a slash). Compared with left()
// rather than LIKE, so a ref's own % or _ means nothing.
func (db *DB) DeleteConnectorFindingsUnder(ctx context.Context, tenantID, connectorID uuid.UUID, prefix string) (int, error) {
	n := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			delete from discovery_findings
			where connector_id = $1 and left(item_ref, length($2) + 1) = $2 || '/'`, connectorID, prefix)
		n = int(tag.RowsAffected())
		return err
	})
	return n, err
}

// RetireConnectorFindings removes what a completed full listing did not see
// again. Only after a full listing: a delta sync sees only what changed.
func (db *DB) RetireConnectorFindings(ctx context.Context, tenantID, connectorID uuid.UUID, generation string) (int, error) {
	n := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from discovery_findings where connector_id = $1 and generation <> $2`,
			connectorID, generation)
		n = int(tag.RowsAffected())
		return err
	})
	return n, err
}

// ConnectorFindingsByRef reads a connector's stored findings, keyed by item
// ref: a sync uses it to skip re-reading an item whose version is unchanged.
func (db *DB) ConnectorFindingsByRef(ctx context.Context, tenantID, connectorID uuid.UUID) (map[string]ConnectorFinding, error) {
	out := map[string]ConnectorFinding{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+connectorFindingColumns+`, false, 0
			from discovery_findings f join cloud_connectors c on c.id = f.connector_id
			where f.connector_id = $1`, connectorID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanConnectorFinding(rows)
			if err != nil {
				return err
			}
			out[f.ItemRef] = f
		}
		return rows.Err()
	})
	return out, err
}

const connectorFindingColumns = `f.id, f.connector_id, c.name, c.kind, f.item_ref, f.path, f.web_url,
	f.size_bytes, f.modified_at, f.label, f.matches, f.datasets, f.truncated, f.owner, f.exposure,
	f.sharing, f.content_hash, f.version, f.first_seen, f.last_seen`

func scanConnectorFinding(row pgx.Row) (ConnectorFinding, error) {
	var f ConnectorFinding
	err := row.Scan(&f.ID, &f.ConnectorID, &f.ConnectorName, &f.Kind, &f.ItemRef, &f.Path, &f.WebURL,
		&f.SizeBytes, &f.ModifiedAt, &f.Label, &f.Matches, &f.Datasets, &f.Truncated, &f.Owner, &f.Exposure,
		&f.Sharing, &f.ContentHash, &f.Version, &f.FirstSeen, &f.LastSeen, &f.Stale, &f.Duplicates)
	return f, err
}

// ConnectorFindingFilter narrows the connector findings list.
type ConnectorFindingFilter struct {
	ConnectorID *uuid.UUID
	Exposure    string
	Label       string
	// StaleOnly and DuplicateOnly keep only stale, or only duplicated,
	// findings.
	StaleOnly     bool
	DuplicateOnly bool
	Limit         int
}

// The stale and duplicate columns, computed at read time: staleness moves
// with the clock and duplication with every other connector's findings, so
// neither is stored.
const connectorFindingDerived = `,
	(f.modified_at is not null and f.modified_at < now() - make_interval(days => c.stale_days)) as stale,
	(select count(*) from discovery_findings d
	  where f.content_hash <> '' and d.content_hash = f.content_hash and d.id <> f.id)::int as dups`

// ListConnectorFindings is the console's connector findings list: widest
// exposure and highest label first.
func (db *DB) ListConnectorFindings(ctx context.Context, tenantID uuid.UUID, flt ConnectorFindingFilter) ([]ConnectorFinding, error) {
	if flt.Limit <= 0 || flt.Limit > 1000 {
		flt.Limit = 200
	}
	var out []ConnectorFinding
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select * from (
				select `+connectorFindingColumns+connectorFindingDerived+`
				from discovery_findings f join cloud_connectors c on c.id = f.connector_id
				where f.source = 'connector'
				  and ($1::uuid is null or f.connector_id = $1::uuid)
				  and ($2 = '' or f.exposure = $2)
				  and ($3 = '' or f.label = $3)
			) x
			where (not $4 or x.stale)
			  and (not $5 or x.dups > 0)
			order by case x.exposure when 'public' then 0 when 'external' then 1 when 'internal' then 2 else 3 end,
			         x.label desc, x.path
			limit $6`, flt.ConnectorID, flt.Exposure, flt.Label, flt.StaleOnly, flt.DuplicateOnly, flt.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanConnectorFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// ConnectorFindingByID reads one connector finding.
func (db *DB) ConnectorFindingByID(ctx context.Context, tenantID, id uuid.UUID) (ConnectorFinding, error) {
	var out ConnectorFinding
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanConnectorFinding(tx.QueryRow(ctx, `
			select `+connectorFindingColumns+connectorFindingDerived+`
			from discovery_findings f join cloud_connectors c on c.id = f.connector_id
			where f.id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ConnectorFinding{}, ErrNoConnectorFinding
	}
	return out, err
}

// ConnectorAction is one remediation a connector attempted.
type ConnectorAction struct {
	ID          uuid.UUID  `json:"id"`
	TenantID    uuid.UUID  `json:"-"`
	ConnectorID uuid.UUID  `json:"connector_id"`
	FindingID   *uuid.UUID `json:"finding_id,omitempty"`
	ItemRef     string     `json:"item_ref"`
	Path        string     `json:"path"`
	Action      string     `json:"action"`
	Status      string     `json:"status"`
	Detail      string     `json:"detail,omitempty"`
	Origin      string     `json:"origin"`
	RequestedBy *uuid.UUID `json:"requested_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// RecordConnectorAction appends to a connector's remediation history.
func (db *DB) RecordConnectorAction(ctx context.Context, a ConnectorAction) (ConnectorAction, error) {
	err := db.InTenant(ctx, a.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into connector_actions
				(id, tenant_id, connector_id, finding_id, item_ref, path, action, status, detail, origin, requested_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			returning id, created_at`,
			NewID(), a.TenantID, a.ConnectorID, a.FindingID, a.ItemRef, clip(a.Path, 2000), a.Action, a.Status,
			clip(a.Detail, 500), a.Origin, a.RequestedBy).Scan(&a.ID, &a.CreatedAt)
	})
	if err != nil {
		return ConnectorAction{}, fmt.Errorf("store: record connector action: %w", err)
	}
	return a, nil
}

// ListConnectorActions is a connector's remediation history, newest first.
func (db *DB) ListConnectorActions(ctx context.Context, tenantID, connectorID uuid.UUID, limit int) ([]ConnectorAction, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []ConnectorAction
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, connector_id, finding_id, item_ref, path, action, status, detail,
			       origin, requested_by, created_at
			from connector_actions where connector_id = $1
			order by created_at desc limit $2`, connectorID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a ConnectorAction
			if err := rows.Scan(&a.ID, &a.TenantID, &a.ConnectorID, &a.FindingID, &a.ItemRef, &a.Path,
				&a.Action, &a.Status, &a.Detail, &a.Origin, &a.RequestedBy, &a.CreatedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ConnectorActionsForFinding is one connector finding's remediation
// history, newest first: what discovery remediation shows for a cloud or
// database finding, where an endpoint finding shows its device actions.
func (db *DB) ConnectorActionsForFinding(ctx context.Context, tenantID, findingID uuid.UUID, limit int) ([]ConnectorAction, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []ConnectorAction{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, connector_id, finding_id, item_ref, path, action, status, detail,
			       origin, requested_by, created_at
			from connector_actions where finding_id = $1
			order by created_at desc limit $2`, findingID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a ConnectorAction
			if err := rows.Scan(&a.ID, &a.TenantID, &a.ConnectorID, &a.FindingID, &a.ItemRef, &a.Path,
				&a.Action, &a.Status, &a.Detail, &a.Origin, &a.RequestedBy, &a.CreatedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}
