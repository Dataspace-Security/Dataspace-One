package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Status is one component's health as the status page reports it. The three
// values are ordered: worse sorts later, which is what makes "the worst of a
// day's samples" and "the worst component" the same comparison.
type Status string

const (
	StatusOK       Status = "ok"
	StatusDegraded Status = "degraded"
	StatusOutage   Status = "outage"
)

// Worse reports whether a is a worse state than b.
func (a Status) Worse(b Status) bool { return statusRank(a) > statusRank(b) }

func statusRank(s Status) int {
	switch s {
	case StatusDegraded:
		return 1
	case StatusOutage:
		return 2
	}
	return 0
}

// StatusSample is one component's state at one sampling minute. See the
// header of 0055_status_incidents.sql for why samples rather than transitions.
type StatusSample struct {
	Minute    time.Time
	Component string
	Status    Status
}

// RecordStatusSamples writes one sampling tick. The minute is truncated here
// so two replicas ticking in the same minute write the same key, and the
// conflict clause makes the second a no-op rather than an error.
//
// System-scoped: the tables are deployment-wide, with no tenant to bind.
func (db *DB) RecordStatusSamples(ctx context.Context, at time.Time, samples []StatusSample) error {
	minute := at.UTC().Truncate(time.Minute)
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		for _, s := range samples {
			if _, err := tx.Exec(ctx, `
				insert into status_samples (minute, component, status)
				values ($1, $2, $3)
				on conflict (component, minute) do nothing`,
				minute, s.Component, string(s.Status)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: record status samples: %w", err)
	}
	return nil
}

// PruneStatusSamples drops samples older than keep, and returns how many went.
func (db *DB) PruneStatusSamples(ctx context.Context, now time.Time, keep time.Duration) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from status_samples where minute < $1`, now.Add(-keep))
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: prune status samples: %w", err)
	}
	return n, nil
}

// StatusHistory is what ninety days of samples say about one component.
type StatusHistory struct {
	// Days holds one entry per calendar day (UTC), oldest first, exactly
	// `days` long. Empty string means no sample was taken that day -- the page
	// draws it as unknown, not as healthy.
	Days []Status
	// OKSamples and Samples give the uptime: the share of ticks on which the
	// component answered ok. Samples is zero when nothing has been recorded
	// yet, and the caller reports no uptime rather than 100%.
	OKSamples, Samples int
}

// StatusHistories reads the last `days` days of samples for every component
// that has any, keyed by component name. Day boundaries are UTC: the page is
// public and read from anywhere, and a deployment-wide day has to be the same
// day for everyone who looks at it.
func (db *DB) StatusHistories(ctx context.Context, now time.Time, days int) (map[string]StatusHistory, error) {
	if days <= 0 {
		return nil, errors.New("store: status history needs a positive day count")
	}
	today := now.UTC().Truncate(24 * time.Hour)
	first := today.AddDate(0, 0, -(days - 1))

	out := map[string]StatusHistory{}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select component,
			       date_trunc('day', minute at time zone 'UTC') as day,
			       max(case status when 'outage' then 2 when 'degraded' then 1 else 0 end),
			       count(*) filter (where status = 'ok'),
			       count(*)
			from status_samples
			where minute >= $1
			group by component, day
			order by component, day`, first)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				component   string
				day         time.Time
				worst       int
				ok, samples int
			)
			if err := rows.Scan(&component, &day, &worst, &ok, &samples); err != nil {
				return err
			}
			h, present := out[component]
			if !present {
				h.Days = make([]Status, days)
			}
			// date_trunc on a timestamp without zone comes back as local
			// midnight in the session zone; pin it to UTC before indexing.
			idx := int(time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC).Sub(first).Hours() / 24)
			if idx >= 0 && idx < days {
				h.Days[idx] = []Status{StatusOK, StatusDegraded, StatusOutage}[worst]
			}
			h.OKSamples += ok
			h.Samples += samples
			out[component] = h
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: status histories: %w", err)
	}
	return out, nil
}

// --- Incidents -------------------------------------------------------------

// ErrStatusUnresolved means a postmortem was offered for an incident that is not resolved.
var ErrStatusUnresolved = errors.New("store: the incident is not resolved")

// StatusIncident is an operator-written incident on the public status page.
type StatusIncident struct {
	ID     uuid.UUID
	Title  string
	Region string
	State  string // investigating | identified | monitoring | resolved
	// Postmortem is written after the incident is resolved. Empty until then.
	Postmortem string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	Updates    []StatusUpdate // newest first
}

// StatusUpdate is one timestamped line in an incident's timeline.
type StatusUpdate struct {
	ID        uuid.UUID
	State     string
	Body      string
	CreatedAt time.Time
}

// StatusIncidentStates is the vocabulary the check constraints accept, in
// the order an incident normally moves through them.
var StatusIncidentStates = []string{"investigating", "identified", "monitoring", "resolved"}

func validStatusIncidentState(s string) bool {
	for _, want := range StatusIncidentStates {
		if s == want {
			return true
		}
	}
	return false
}

// CreateStatusIncident opens an incident with its first update.
func (db *DB) CreateStatusIncident(ctx context.Context, title, region, state, body string, now time.Time) (StatusIncident, error) {
	if !validStatusIncidentState(state) {
		return StatusIncident{}, fmt.Errorf("store: status incident state %q is not one of %v", state, StatusIncidentStates)
	}
	inc := StatusIncident{
		ID: NewID(), Title: title, Region: region, State: state,
		CreatedAt: now, UpdatedAt: now,
		Updates: []StatusUpdate{{ID: NewID(), State: state, Body: body, CreatedAt: now}},
	}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into status_incidents (id, title, region, state, created_at, updated_at)
			values ($1, $2, $3, $4, $5, $5)`,
			inc.ID, inc.Title, inc.Region, inc.State, now); err != nil {
			return err
		}
		u := inc.Updates[0]
		_, err := tx.Exec(ctx, `
			insert into status_updates (id, incident_id, state, body, created_at)
			values ($1, $2, $3, $4, $5)`, u.ID, inc.ID, u.State, u.Body, now)
		return err
	})
	if err != nil {
		return StatusIncident{}, fmt.Errorf("store: create status incident: %w", err)
	}
	return inc, nil
}

// AddStatusUpdate appends to an incident's timeline and moves its state.
// pgx.ErrNoRows when there is no such incident.
func (db *DB) AddStatusUpdate(ctx context.Context, incidentID uuid.UUID, state, body string, now time.Time) (StatusUpdate, error) {
	if !validStatusIncidentState(state) {
		return StatusUpdate{}, fmt.Errorf("store: status incident state %q is not one of %v", state, StatusIncidentStates)
	}
	u := StatusUpdate{ID: NewID(), State: state, Body: body, CreatedAt: now}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update status_incidents set state = $2, updated_at = $3 where id = $1`,
			incidentID, state, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		_, err = tx.Exec(ctx, `
			insert into status_updates (id, incident_id, state, body, created_at)
			values ($1, $2, $3, $4, $5)`, u.ID, incidentID, state, body, now)
		return err
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return StatusUpdate{}, pgx.ErrNoRows
		}
		return StatusUpdate{}, fmt.Errorf("store: add status update: %w", err)
	}
	return u, nil
}

// SetStatusPostmortem writes the account on a resolved incident. An unknown
// incident is pgx.ErrNoRows. An incident that is not resolved is ErrStatusUnresolved.
func (db *DB) SetStatusPostmortem(ctx context.Context, incidentID uuid.UUID, text string, now time.Time) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update status_incidents set postmortem = $2, updated_at = $3
			where id = $1 and state = 'resolved'`, incidentID, text, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var state string
		err = tx.QueryRow(ctx, `select state from status_incidents where id = $1`, incidentID).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return pgx.ErrNoRows
		}
		if err != nil {
			return err
		}
		return ErrStatusUnresolved
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrStatusUnresolved) {
			return err
		}
		return fmt.Errorf("store: set status postmortem: %w", err)
	}
	return nil
}

// ListStatusIncidents returns the newest `limit` incidents with their
// timelines, newest first within each.
func (db *DB) ListStatusIncidents(ctx context.Context, limit int) ([]StatusIncident, error) {
	var out []StatusIncident
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, title, region, state, postmortem, created_at, updated_at
			from status_incidents
			order by created_at desc
			limit $1`, limit)
		if err != nil {
			return err
		}
		byID := map[uuid.UUID]int{}
		for rows.Next() {
			var inc StatusIncident
			if err := rows.Scan(&inc.ID, &inc.Title, &inc.Region, &inc.State, &inc.Postmortem, &inc.CreatedAt, &inc.UpdatedAt); err != nil {
				rows.Close()
				return err
			}
			byID[inc.ID] = len(out)
			out = append(out, inc)
		}
		rows.Close()
		if err := rows.Err(); err != nil || len(out) == 0 {
			return err
		}

		ids := make([]uuid.UUID, 0, len(out))
		for _, inc := range out {
			ids = append(ids, inc.ID)
		}
		urows, err := tx.Query(ctx, `
			select id, incident_id, state, body, created_at
			from status_updates
			where incident_id = any($1)
			order by created_at desc, id desc`, ids)
		if err != nil {
			return err
		}
		defer urows.Close()
		for urows.Next() {
			var (
				u   StatusUpdate
				inc uuid.UUID
			)
			if err := urows.Scan(&u.ID, &inc, &u.State, &u.Body, &u.CreatedAt); err != nil {
				return err
			}
			if i, ok := byID[inc]; ok {
				out[i].Updates = append(out[i].Updates, u)
			}
		}
		return urows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list status incidents: %w", err)
	}
	return out, nil
}

// PruneStatusIncidents drops incidents last touched more than keep ago. The
// page promises they are kept for two years, and a promise with no sweeper
// behind it is one the database quietly breaks the other way.
func (db *DB) PruneStatusIncidents(ctx context.Context, now time.Time, keep time.Duration) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from status_incidents where updated_at < $1`, now.Add(-keep))
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: prune status incidents: %w", err)
	}
	return n, nil
}

// --- Release notes ---------------------------------------------------------

// LastSeenRelease is the version a user has read the release notes up to,
// or "" when they never marked them read.
func (db *DB) LastSeenRelease(ctx context.Context, tenantID, userID uuid.UUID) (string, error) {
	var seen string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select coalesce(last_seen_release, '') from users
			where tenant_id = $1 and id = $2`, tenantID, userID).Scan(&seen)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", pgx.ErrNoRows
		}
		return "", fmt.Errorf("store: last seen release: %w", err)
	}
	return seen, nil
}

// SetLastSeenRelease records the version a user has read up to.
func (db *DB) SetLastSeenRelease(ctx context.Context, tenantID, userID uuid.UUID, version string) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set last_seen_release = $3
			where tenant_id = $1 and id = $2`, tenantID, userID, version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pgx.ErrNoRows
		}
		return fmt.Errorf("store: set last seen release: %w", err)
	}
	return nil
}

// --- Probes the status page runs ------------------------------------------

// errProbeRollback is the sentinel ProbeWritePath returns from inside its
// transaction so the insert is rolled back rather than committed.
var errProbeRollback = errors.New("store: probe rollback")

// ProbeWritePath proves the database will accept a write right now: an
// insert that is rolled back. A ping only proves a connection; a write
// proves WAL, locks and disk, which is what "event ingestion" actually
// needs. Nothing is left behind.
func (db *DB) ProbeWritePath(ctx context.Context) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into status_samples (minute, component, status)
			values (now(), '__probe__', 'ok')`); err != nil {
			return err
		}
		return errProbeRollback
	})
	if errors.Is(err, errProbeRollback) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: probe write path: %w", err)
	}
	return nil
}

// SinkHealth counts the deployment's enabled outbound destinations -- SIEM
// and ticketing -- and how many of them most recently failed.
type SinkHealth struct {
	Enabled, Failing int
	// FailingTenants is how many distinct tenants own a failing destination.
	// A destination is the customer's own endpoint, so one tenant's collector
	// being down is that tenant's news; the same failure across several
	// tenants at once is what suggests the platform's own egress is at fault.
	FailingTenants int
}

// OutboundSinkHealth reads every tenant's destinations at once. A failing
// sink is one whose last error is more recent than its last success. A
// destination paused because its workspace's plan does not include the feature
// is not failing: nothing is wrong with the delivery, it is not being attempted.
//
// System-scoped: the status page reports on the deployment, and whether
// *any* tenant's webhook is failing is the question -- not which.
func (db *DB) OutboundSinkHealth(ctx context.Context) (SinkHealth, error) {
	var h SinkHealth
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*),
			       count(*) filter (where failing),
			       count(distinct tenant_id) filter (where failing)
			from (
				select tenant_id, enabled, last_ok_at, last_error_at,
				       (last_error_at is not null
				        and (last_ok_at is null or last_error_at > last_ok_at)
				        and coalesce(last_error, '') not like 'Paused:%') as failing
				from siem_destinations
				union all
				select tenant_id, enabled, last_ok_at, last_error_at,
				       (last_error_at is not null
				        and (last_ok_at is null or last_error_at > last_ok_at)
				        and coalesce(last_error, '') not like 'Paused:%') as failing
				from ticketing_destinations
			) sinks
			where enabled`).Scan(&h.Enabled, &h.Failing, &h.FailingTenants)
	})
	if err != nil {
		return SinkHealth{}, fmt.Errorf("store: outbound sink health: %w", err)
	}
	return h, nil
}

// OIDCIssuers lists every distinct identity-provider issuer configured
// across the deployment, so the sign-in probe can check each one's discovery
// document is reachable. System-scoped for the same reason as the sinks.
func (db *DB) OIDCIssuers(ctx context.Context) ([]string, error) {
	var issuers []string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct issuer from tenant_oidc order by issuer`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var issuer string
			if err := rows.Scan(&issuer); err != nil {
				return err
			}
			issuers = append(issuers, issuer)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: oidc issuers: %w", err)
	}
	return issuers, nil
}
