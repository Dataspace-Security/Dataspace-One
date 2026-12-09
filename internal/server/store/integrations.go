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

// Native ticketing links, response playbooks and the incident automation
// outbox (0111_integrations_and_playbooks.sql).

// --- Incident tickets ---------------------------------------------------------

// IncidentTicket is one external record (a ServiceNow incident, a Jira
// issue) made for an incident.
type IncidentTicket struct {
	ID              uuid.UUID  `json:"id"`
	TenantID        uuid.UUID  `json:"-"`
	IncidentID      uuid.UUID  `json:"incident_id"`
	DestinationID   *uuid.UUID `json:"destination_id,omitempty"`
	DestinationName string     `json:"destination"`
	Kind            string     `json:"kind"`
	ExternalKey     string     `json:"external_key,omitempty"`
	ExternalID      string     `json:"-"`
	ExternalURL     string     `json:"external_url,omitempty"`
	// State is pending (being created), open, failed or resolved.
	State          string     `json:"state"`
	ExternalStatus string     `json:"external_status,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	Source         string     `json:"source"`
	CreatedAt      time.Time  `json:"created_at"`
	LastSyncedAt   *time.Time `json:"last_synced_at,omitempty"`
	AppliedAt      *time.Time `json:"applied_at,omitempty"`
}

const incidentTicketColumns = `id, tenant_id, incident_id, destination_id, destination_name, kind,
	coalesce(external_key, ''), coalesce(external_id, ''), coalesce(external_url, ''),
	state, coalesce(external_status, ''), coalesce(last_error, ''), source, created_at,
	last_synced_at, applied_at`

func scanIncidentTicket(row pgx.Row) (IncidentTicket, error) {
	var t IncidentTicket
	err := row.Scan(&t.ID, &t.TenantID, &t.IncidentID, &t.DestinationID, &t.DestinationName, &t.Kind,
		&t.ExternalKey, &t.ExternalID, &t.ExternalURL, &t.State, &t.ExternalStatus, &t.LastError,
		&t.Source, &t.CreatedAt, &t.LastSyncedAt, &t.AppliedAt)
	return t, err
}

// ticketClaimStale is how long a pending claim stands before another caller
// may take it over: far longer than one create call can take, so a live
// claim is never stolen, and short enough that a replica that died
// mid-create does not leave the incident without its record for long.
const ticketClaimStale = 10 * time.Minute

// ClaimIncidentTicket reserves the one record an incident may have in a
// destination, or returns the one that already exists.
//
// claimed is true when the caller now holds the reservation and should
// create the record; false when a record exists (or is being created) and
// the caller should do nothing but report it. A failed attempt, or a claim
// older than ticketClaimStale, is taken over, which is how a retry works.
func (db *DB) ClaimIncidentTicket(ctx context.Context, tenantID, incidentID uuid.UUID,
	dest TicketingDestination, source string, by *uuid.UUID) (IncidentTicket, bool, error) {

	var t IncidentTicket
	claimed := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			insert into incident_tickets
				(id, tenant_id, incident_id, destination_id, destination_name, kind, source, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			on conflict (tenant_id, incident_id, destination_id) where destination_id is not null
			do update set state = 'pending', last_error = null, source = excluded.source,
			              created_by = excluded.created_by, created_at = now()
			where incident_tickets.state = 'failed'
			   or (incident_tickets.state = 'pending' and incident_tickets.created_at < now() - $9::interval)
			returning `+incidentTicketColumns,
			NewID(), tenantID, incidentID, dest.ID, dest.Name, dest.Kind, source, by,
			ticketClaimStale.String())
		var err error
		t, err = scanIncidentTicket(row)
		if err == nil {
			claimed = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		t, err = scanIncidentTicket(tx.QueryRow(ctx, `select `+incidentTicketColumns+`
			from incident_tickets where incident_id = $1 and destination_id = $2`, incidentID, dest.ID))
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return IncidentTicket{}, false, ErrIncidentNotFound
	}
	if err != nil {
		return IncidentTicket{}, false, fmt.Errorf("store: claim incident ticket: %w", err)
	}
	return t, claimed, nil
}

// CompleteIncidentTicket records the record the far side made.
func (db *DB) CompleteIncidentTicket(ctx context.Context, tenantID, id uuid.UUID, key, externalID, url, status string) (IncidentTicket, error) {
	var t IncidentTicket
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		t, err = scanIncidentTicket(tx.QueryRow(ctx, `
			update incident_tickets
			set state = 'open', external_key = $2, external_id = $3, external_url = nullif($4, ''),
			    external_status = nullif($5, ''), last_error = null
			where id = $1
			returning `+incidentTicketColumns,
			id, clip(key, 200), clip(externalID, 200), clip(url, 2000), clip(status, 200)))
		return err
	})
	return t, err
}

// FailIncidentTicket records why a create failed. The row stays, so the
// incident shows the failure, and a later claim takes it over.
func (db *DB) FailIncidentTicket(ctx context.Context, tenantID, id uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update incident_tickets set state = 'failed', last_error = $2 where id = $1`,
			id, clip(reason, 500))
		return err
	})
}

// IncidentTicketsFor returns the external records for each incident.
func (db *DB) IncidentTicketsFor(ctx context.Context, tenantID uuid.UUID, incidentIDs []uuid.UUID) (map[uuid.UUID][]IncidentTicket, error) {
	out := map[uuid.UUID][]IncidentTicket{}
	if len(incidentIDs) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+incidentTicketColumns+`
			from incident_tickets where incident_id = any($1) order by created_at`, incidentIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanIncidentTicket(rows)
			if err != nil {
				return err
			}
			out[t.IncidentID] = append(out[t.IncidentID], t)
		}
		return rows.Err()
	})
	return out, err
}

// OpenIncidentTicketsForSync returns a destination's open records, least
// recently checked first, so a destination with more open records than one
// poll reads still has every one of them checked in turn.
func (db *DB) OpenIncidentTicketsForSync(ctx context.Context, tenantID, destID uuid.UUID, limit int) ([]IncidentTicket, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []IncidentTicket
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+incidentTicketColumns+`
			from incident_tickets
			where destination_id = $1 and state = 'open'
			order by last_synced_at nulls first, created_at
			limit $2`, destID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanIncidentTicket(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// RecordIncidentTicketStatus stores what the status poll read. resolved
// moves the row to resolved, which takes it out of the poll.
func (db *DB) RecordIncidentTicketStatus(ctx context.Context, tenantID, id uuid.UUID, status string, resolved bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update incident_tickets
			set external_status = nullif($2, ''), last_synced_at = now(),
			    state = case when $3 then 'resolved' else state end
			where id = $1`, id, clip(status, 200), resolved)
		return err
	})
}

// MarkIncidentTicketApplied records that a resolved record has been carried
// back to its incident. Returns false when it already had been, so the note
// and the audit entry are written once.
func (db *DB) MarkIncidentTicketApplied(ctx context.Context, tenantID, id uuid.UUID) (bool, error) {
	var changed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update incident_tickets set applied_at = now() where id = $1 and applied_at is null`, id)
		changed = tag.RowsAffected() == 1
		return err
	})
	return changed, err
}

// ResolveIncidentBySystem resolves an incident with no human resolver: a
// record closed in ServiceNow or Jira. Returns false when the incident was
// already resolved, which is left exactly as the analyst closed it.
func (db *DB) ResolveIncidentBySystem(ctx context.Context, tenantID, incidentID uuid.UUID, resolution string) (bool, error) {
	var changed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update incidents
			set status = 'resolved', resolution = $2, fp_detector = null, fp_cause = null,
			    resolved_by = null, resolved_at = now(), updated_at = now()
			where id = $1 and status not in ('resolved', 'closed')`, incidentID, resolution)
		changed = tag.RowsAffected() == 1
		return err
	})
	return changed, err
}

// AddSystemIncidentNote appends a note no person wrote -- an integration's
// account of what happened elsewhere. author names the integration.
func (db *DB) AddSystemIncidentNote(ctx context.Context, tenantID, incidentID uuid.UUID, author, body string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into incident_notes (id, tenant_id, incident_id, author_id, author_email, body)
			values ($1, $2, $3, null, $4, $5)`,
			NewID(), tenantID, incidentID, author, clip(body, 7900))
		return err
	})
}

// AddIncidentTagBySystem labels an incident with no human author (a
// playbook). The same cap and the same no-op on a repeat as AddIncidentTags.
func (db *DB) AddIncidentTagBySystem(ctx context.Context, tenantID, incidentID uuid.UUID, tag string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into incident_tags (tenant_id, incident_id, tag, created_by)
			select $1, i.id, $3, null
			from incidents i
			where i.id = $2
			  and (select count(*) from incident_tags t where t.incident_id = i.id) < $4
			on conflict do nothing`, tenantID, incidentID, tag, MaxTagsPerIncident)
		return err
	})
}

// --- Playbooks ----------------------------------------------------------------

// Playbook is a tenant's rule: when an incident matches, run the steps.
type Playbook struct {
	ID          uuid.UUID       `json:"id"`
	TenantID    uuid.UUID       `json:"-"`
	Name        string          `json:"name"`
	Enabled     bool            `json:"enabled"`
	Triggers    []string        `json:"triggers"`
	MinSeverity string          `json:"min_severity,omitempty"`
	MinRisk     *int            `json:"min_risk,omitempty"`
	PolicyIDs   []uuid.UUID     `json:"policy_ids"`
	Channels    []string        `json:"channels"`
	Steps       json.RawMessage `json:"steps"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	// DeviceGroupIDs narrows the playbook to incidents on devices in these
	// groups (empty = any); SLABreached to incidents past their SLA
	// (0221, GC8).
	DeviceGroupIDs []uuid.UUID `json:"device_group_ids"`
	SLABreached    bool        `json:"sla_breached"`
}

const playbookColumns = `id, tenant_id, name, enabled, triggers, coalesce(min_severity, ''), min_risk,
	policy_ids, channels, steps, created_at, updated_at, device_group_ids, sla_breached`

func scanPlaybook(row pgx.Row) (Playbook, error) {
	var p Playbook
	err := row.Scan(&p.ID, &p.TenantID, &p.Name, &p.Enabled, &p.Triggers, &p.MinSeverity, &p.MinRisk,
		&p.PolicyIDs, &p.Channels, &p.Steps, &p.CreatedAt, &p.UpdatedAt, &p.DeviceGroupIDs, &p.SLABreached)
	return p, err
}

// ErrPlaybookNameTaken is a second playbook with the same name.
var ErrPlaybookNameTaken = errors.New("store: a playbook with that name already exists")

// SavePlaybook creates a playbook (zero ID) or replaces one.
func (db *DB) SavePlaybook(ctx context.Context, p Playbook, by *uuid.UUID) (Playbook, error) {
	if p.PolicyIDs == nil {
		p.PolicyIDs = []uuid.UUID{}
	}
	if p.Channels == nil {
		p.Channels = []string{}
	}
	if p.DeviceGroupIDs == nil {
		p.DeviceGroupIDs = []uuid.UUID{}
	}
	if len(p.Steps) == 0 {
		p.Steps = json.RawMessage(`[]`)
	}
	err := db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var row pgx.Row
		if p.ID == uuid.Nil {
			row = tx.QueryRow(ctx, `
				insert into playbooks (id, tenant_id, name, enabled, triggers, min_severity, min_risk,
				                       policy_ids, channels, steps, created_by, device_group_ids, sla_breached)
				values ($1, $2, $3, $4, $5, nullif($6, ''), $7, $8, $9, $10, $11, $12, $13)
				returning `+playbookColumns,
				NewID(), p.TenantID, p.Name, p.Enabled, p.Triggers, p.MinSeverity, p.MinRisk,
				p.PolicyIDs, p.Channels, p.Steps, by, p.DeviceGroupIDs, p.SLABreached)
		} else {
			row = tx.QueryRow(ctx, `
				update playbooks
				set name = $2, enabled = $3, triggers = $4, min_severity = nullif($5, ''), min_risk = $6,
				    policy_ids = $7, channels = $8, steps = $9, updated_at = now(),
				    device_group_ids = $10, sla_breached = $11
				where id = $1
				returning `+playbookColumns,
				p.ID, p.Name, p.Enabled, p.Triggers, p.MinSeverity, p.MinRisk,
				p.PolicyIDs, p.Channels, p.Steps, p.DeviceGroupIDs, p.SLABreached)
		}
		var err error
		p, err = scanPlaybook(row)
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return Playbook{}, ErrPlaybookNameTaken
	}
	if err != nil {
		return Playbook{}, err
	}
	return p, nil
}

// ListPlaybooks returns a tenant's playbooks by name.
func (db *DB) ListPlaybooks(ctx context.Context, tenantID uuid.UUID) ([]Playbook, error) {
	var out []Playbook
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+playbookColumns+` from playbooks order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			p, err := scanPlaybook(rows)
			if err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// GetPlaybook reads one playbook; pgx.ErrNoRows when the tenant has none
// by that id.
func (db *DB) GetPlaybook(ctx context.Context, tenantID, id uuid.UUID) (Playbook, error) {
	var p Playbook
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		p, err = scanPlaybook(tx.QueryRow(ctx, `select `+playbookColumns+` from playbooks where id = $1`, id))
		return err
	})
	return p, err
}

// DeletePlaybook removes a playbook and its run history.
func (db *DB) DeletePlaybook(ctx context.Context, tenantID, id uuid.UUID) (string, error) {
	var name string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `delete from playbooks where id = $1 returning name`, id).Scan(&name)
	})
	return name, err
}

// PlaybookRun is one playbook's run against one incident.
type PlaybookRun struct {
	ID           uuid.UUID       `json:"id"`
	PlaybookID   uuid.UUID       `json:"playbook_id"`
	PlaybookName string          `json:"playbook_name"`
	IncidentID   uuid.UUID       `json:"incident_id"`
	Trigger      string          `json:"trigger"`
	Status       string          `json:"status"`
	Results      json.RawMessage `json:"results"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
}

// ClaimPlaybookRun records that a playbook is running for an incident's
// trigger occurrence. claimed is false when a run already exists for that
// key: the steps have run (or are running) and must not run again.
func (db *DB) ClaimPlaybookRun(ctx context.Context, tenantID uuid.UUID, pb Playbook, incidentID uuid.UUID,
	trigger, triggerKey string) (uuid.UUID, bool, error) {

	id := NewID()
	claimed := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into playbook_runs (id, tenant_id, playbook_id, playbook_name, incident_id, trigger, trigger_key)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, playbook_id, incident_id, trigger_key) do nothing`,
			id, tenantID, pb.ID, pb.Name, incidentID, trigger, triggerKey)
		claimed = tag.RowsAffected() == 1
		return err
	})
	return id, claimed, err
}

// FinishPlaybookRun stores a run's outcome.
func (db *DB) FinishPlaybookRun(ctx context.Context, tenantID, runID uuid.UUID, status string, results json.RawMessage) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update playbook_runs set status = $2, results = $3, finished_at = now() where id = $1`,
			runID, status, results)
		return err
	})
}

// ListPlaybookRuns returns a tenant's recent runs, newest first, optionally
// for one playbook or one incident.
func (db *DB) ListPlaybookRuns(ctx context.Context, tenantID uuid.UUID, playbookID, incidentID *uuid.UUID, limit int) ([]PlaybookRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []PlaybookRun
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, playbook_id, playbook_name, incident_id, trigger, status, results, started_at, finished_at
			from playbook_runs
			where ($1::uuid is null or playbook_id = $1) and ($2::uuid is null or incident_id = $2)
			order by started_at desc
			limit $3`, playbookID, incidentID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r PlaybookRun
			if err := rows.Scan(&r.ID, &r.PlaybookID, &r.PlaybookName, &r.IncidentID, &r.Trigger,
				&r.Status, &r.Results, &r.StartedAt, &r.FinishedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// --- The automation outbox ----------------------------------------------------

// Automation triggers.
const (
	TriggerOpened    = "opened"
	TriggerEscalated = "escalated"
)

// EnqueueIncidentAutomation files an incident for the automation worker.
// key distinguishes occurrences of the same trigger (an incident opened,
// resolved and reopened is two "opened" occurrences); a repeat of the same
// key is a no-op, which is what makes the callers safe to retry.
func (db *DB) EnqueueIncidentAutomation(ctx context.Context, tenantID, incidentID uuid.UUID, trigger, key string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into incident_automation_queue (id, tenant_id, incident_id, trigger, trigger_key)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, incident_id, trigger_key) do nothing`,
			NewID(), tenantID, incidentID, trigger, key)
		return err
	})
}

// AutomationJob is one claimed outbox row.
type AutomationJob struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	IncidentID uuid.UUID
	Trigger    string
	TriggerKey string
	Attempts   int
}

// ClaimIncidentAutomation claims due outbox rows across every tenant.
// System-scoped, and a locked UPDATE, so replicas split the rows between
// them, the same as the webhook delivery worker.
func (db *DB) ClaimIncidentAutomation(ctx context.Context, lease time.Duration, limit int) ([]AutomationJob, error) {
	var out []AutomationJob
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update incident_automation_queue q
			set claimed_until = now() + $1::interval, attempts = q.attempts + 1
			where q.id in (
				select id from incident_automation_queue
				where claimed_until is null or claimed_until < now()
				order by created_at
				limit $2
				for update skip locked)
			returning q.id, q.tenant_id, q.incident_id, q.trigger, q.trigger_key, q.attempts`,
			lease.String(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j AutomationJob
			if err := rows.Scan(&j.ID, &j.TenantID, &j.IncidentID, &j.Trigger, &j.TriggerKey, &j.Attempts); err != nil {
				return err
			}
			out = append(out, j)
		}
		return rows.Err()
	})
	return out, err
}

// FinishIncidentAutomation removes a handled row.
func (db *DB) FinishIncidentAutomation(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `delete from incident_automation_queue where id = $1`, id)
		return err
	})
}

// RetryIncidentAutomation leaves a row for a later pass, after retryIn.
func (db *DB) RetryIncidentAutomation(ctx context.Context, tenantID, id uuid.UUID, reason string, retryIn time.Duration) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update incident_automation_queue
			set last_error = $2, claimed_until = now() + $3::interval
			where id = $1`, id, clip(reason, 500), retryIn.String())
		return err
	})
}

// IncidentDetectorCounts sums detector match counts across an incident's
// events: the masked evidence a ticket carries -- what kinds of data and
// how much, never a value.
func (db *DB) IncidentDetectorCounts(ctx context.Context, tenantID, incidentID uuid.UUID) (map[string]int, error) {
	out := map[string]int{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select m.key, sum(case jsonb_typeof(m.value)
			                      when 'number' then (m.value)::text::int
			                      when 'object' then coalesce((m.value->>'count')::int, 0)
			                      else 0 end)::int
			from events e, jsonb_each(case jsonb_typeof(e.matches) when 'object' then e.matches else '{}'::jsonb end) m
			where e.incident_id = $1
			group by m.key`, incidentID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			out[k] = n
		}
		return rows.Err()
	})
	return out, err
}
