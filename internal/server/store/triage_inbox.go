package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The triage inbox: status counts, tags, bulk actions, the subject's manager,
// trusted activity and the raw material for tuning. See 0103_triage_inbox.sql.

// MaxTagsPerIncident bounds the labels on one incident. Tags are for sorting
// a queue, and a case carrying fifty of them is sorted into nothing.
const MaxTagsPerIncident = 20

// IncidentStatusCounts counts every incident by status, for the inbox tabs.
// The list is a page; the counts are the whole tenant, so a tab never says
// "100" when there are four hundred.
func (db *DB) IncidentStatusCounts(ctx context.Context, tenantID uuid.UUID) (map[string]int, error) {
	out := make(map[string]int, len(IncidentStatuses))
	for _, st := range IncidentStatuses {
		out[st] = 0
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select status, count(*) from incidents group by status`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				status string
				n      int
			)
			if err := rows.Scan(&status, &n); err != nil {
				return err
			}
			out[status] = n
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: incident status counts: %w", err)
	}
	return out, nil
}

// IncidentQueueCounts are the queue's own whole-tenant figures beside the
// status counts: how many incidents match the list's status filter, and how
// many open incidents are past their SLA or have no owner. The list is a page
// of at most 500; these are not, so the band and the "showing N of M" notice
// stay true however long the queue is.
type IncidentQueueCounts struct {
	Matching   int `json:"matching"`
	Overdue    int `json:"overdue"`
	Unassigned int `json:"unassigned"`
}

// CountIncidentQueue counts IncidentQueueCounts. status is as ListIncidentsPage
// takes it.
func (db *DB) CountIncidentQueue(ctx context.Context, tenantID uuid.UUID, status string) (IncidentQueueCounts, error) {
	var out IncidentQueueCounts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select
			  count(*) filter (where $1 = '' or status = $1 or ($1 = 'open' and status not in ('resolved', 'closed'))),
			  count(*) filter (where status not in ('resolved', 'closed') and sla_due_at < now()),
			  count(*) filter (where status not in ('resolved', 'closed') and assigned_to is null)
			from incidents`, status).Scan(&out.Matching, &out.Overdue, &out.Unassigned)
	})
	if err != nil {
		return out, fmt.Errorf("store: incident queue counts: %w", err)
	}
	return out, nil
}

// existingIncidents narrows ids to the incidents this tenant has. RLS hides
// another tenant's, so a foreign id simply drops out.
func existingIncidents(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `select id from incidents where id = any($1) order by id`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// AddIncidentTags labels each named incident with every tag, and returns the
// incidents that exist. Adding a tag an incident already has is a no-op, and
// an incident already at MaxTagsPerIncident takes no more.
func (db *DB) AddIncidentTags(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID, tags []string, by uuid.UUID) ([]uuid.UUID, error) {
	var found []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if found, err = existingIncidents(ctx, tx, ids); err != nil || len(found) == 0 {
			return err
		}
		// One tag at a time so the cap is checked against what the previous
		// insert left behind.
		for _, tag := range tags {
			if _, err := tx.Exec(ctx, `
				insert into incident_tags (tenant_id, incident_id, tag, created_by)
				select $1, i.id, $3, $4
				from incidents i
				where i.id = any($2)
				  and (select count(*) from incident_tags t where t.incident_id = i.id) < $5
				on conflict do nothing`,
				tenantID, found, tag, by, MaxTagsPerIncident); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: add incident tags: %w", err)
	}
	return found, nil
}

// RemoveIncidentTags takes every tag off each named incident, and returns the
// incidents that exist.
func (db *DB) RemoveIncidentTags(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID, tags []string) ([]uuid.UUID, error) {
	var found []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if found, err = existingIncidents(ctx, tx, ids); err != nil || len(found) == 0 {
			return err
		}
		_, err = tx.Exec(ctx,
			`delete from incident_tags where incident_id = any($1) and tag = any($2)`, found, tags)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: remove incident tags: %w", err)
	}
	return found, nil
}

// BulkAssignIncidents is AssignIncident for many incidents in one
// transaction, with the same rule: assigning moves a new incident to
// investigating. Returns the incidents changed.
func (db *DB) BulkAssignIncidents(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID, to *uuid.UUID) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update incidents
			set assigned_to = $2::uuid,
			    status = case
			        when $2::uuid is not null and status in ('new', 'triaged') then 'investigating'
			        else status
			    end,
			    updated_at = now()
			where id = any($1)
			returning id`, ids, to)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: bulk assign: %w", err)
	}
	return out, nil
}

// BulkResolveIncidents resolves every named incident that is still open with
// one verdict. One already resolved or closed is left alone -- re-resolving
// it would overwrite who closed it and why -- and is not in the returned
// list. Which statuses count as open is the transition table's answer
// (incidentSourcesOf), not a second list here.
func (db *DB) BulkResolveIncidents(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID, res Resolution, by uuid.UUID) ([]uuid.UUID, error) {
	detector, cause := res.FPDetector, res.FPCause
	if res.Resolution != "false_positive" {
		detector, cause = "", ""
	}
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update incidents
			set status = 'resolved', resolution = $2,
			    fp_detector = $4, fp_cause = $5,
			    resolved_by = $3, resolved_at = now(), updated_at = now()
			where id = any($1) and status = any($6)
			returning id`, ids, res.Resolution, by, nullable(detector), nullable(cause),
			incidentSourcesOf(IncidentResolved))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: bulk resolve: %w", err)
	}
	return out, nil
}

// --- The subject's manager -------------------------------------------------

// ErrSubjectUnknown means no current account matches the incident's user, so
// nothing is known about who they report to.
var ErrSubjectUnknown = errors.New("store: no directory record for that user")

// ErrNoManager means the account exists and the identity provider has not
// said who manages it.
var ErrNoManager = errors.New("store: no manager is recorded for that user")

// SetUserManager records the manager an identity provider reports for an
// account; "" clears it. changed is false when the account already had that
// manager (or does not exist), so a provider re-sending the same value on
// every sync does not fill the audit log.
func (db *DB) SetUserManager(ctx context.Context, tenantID, userID uuid.UUID, managerEmail string) (changed bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set manager_email = $2
			where id = $1 and manager_email is distinct from $2`,
			userID, nullable(strings.TrimSpace(managerEmail)))
		changed = err == nil && tag.RowsAffected() > 0
		return err
	})
	return changed, err
}

// UserManager reads the manager recorded for an account; "" when none.
func (db *DB) UserManager(ctx context.Context, tenantID, userID uuid.UUID) (string, error) {
	var m string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select coalesce(manager_email, '') from users where id = $1`, userID).Scan(&m)
	})
	return m, err
}

// ResolveManagerRef turns the SCIM enterprise extension's manager.value into
// an address. Identity providers send the manager's id in this service
// provider (Entra ID, Okta), so an id naming a current account here is
// resolved to that account's address; a value that is already an address is
// taken as one. Anything else -- an id from the identity provider's own
// namespace this product never saw -- resolves to "", which records no
// manager rather than a wrong one.
func (db *DB) ResolveManagerRef(ctx context.Context, tenantID uuid.UUID, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", nil
	}
	if id, err := uuid.Parse(ref); err == nil {
		var email string
		err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx,
				`select email from users where id = $1 and removed_at is null`, id).Scan(&email)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		return email, err
	}
	if at := strings.IndexByte(ref, '@'); at > 0 && at < len(ref)-1 && !strings.ContainsAny(ref, " \t\r\n") && len(ref) <= 320 {
		return ref, nil
	}
	return "", nil
}

// SubjectManager is who an incident's user reports to.
type SubjectManager struct {
	// SubjectEmail and SubjectName are the account the user ref matched.
	SubjectEmail string
	SubjectName  string
	ManagerEmail string
}

// ManagerForSubject finds the manager of the person an incident names.
//
// The user ref is what the endpoint reported: a UPN or address
// (priya@corp.example), or a down-level logon name (CORP\priya). An address
// matches an account's address; a logon name matches the local part of
// exactly one account's address, and an ambiguous one matches nothing,
// because emailing the wrong person's manager is worse than emailing nobody.
func (db *DB) ManagerForSubject(ctx context.Context, tenantID uuid.UUID, userRef string) (SubjectManager, error) {
	ref := strings.TrimSpace(userRef)
	if ref == "" {
		return SubjectManager{}, ErrSubjectUnknown
	}
	var candidates []SubjectManager
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		candidates, err = subjectAccounts(ctx, tx, ref)
		return err
	})
	if err != nil {
		return SubjectManager{}, fmt.Errorf("store: manager for subject: %w", err)
	}
	if len(candidates) != 1 {
		return SubjectManager{}, ErrSubjectUnknown
	}
	if candidates[0].ManagerEmail == "" {
		return candidates[0], ErrNoManager
	}
	return candidates[0], nil
}

// subjectAccounts is the matching ManagerForSubject and AccountForUserRef
// share: the accounts a user reference could name. More than one is an
// ambiguous logon name, which callers treat as nobody.
func subjectAccounts(ctx context.Context, tx pgx.Tx, ref string) ([]SubjectManager, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, nil
	}
	var (
		rows pgx.Rows
		err  error
	)
	if strings.Contains(ref, "@") {
		rows, err = tx.Query(ctx, `
			select email, coalesce(display_name, ''), coalesce(manager_email, '')
			from users
			where lower(email) = lower($1) and removed_at is null and not is_service_account`, ref)
	} else {
		local := ref
		if i := strings.LastIndexByte(local, '\\'); i >= 0 {
			local = local[i+1:]
		}
		rows, err = tx.Query(ctx, `
			select email, coalesce(display_name, ''), coalesce(manager_email, '')
			from users
			where lower(split_part(email, '@', 1)) = lower($1)
			  and removed_at is null and not is_service_account
			limit 2`, local)
	}
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (SubjectManager, error) {
		var m SubjectManager
		err := row.Scan(&m.SubjectEmail, &m.SubjectName, &m.ManagerEmail)
		return m, err
	})
}

// MarkManagerEscalated records that the subject's manager was emailed.
func (db *DB) MarkManagerEscalated(ctx context.Context, tenantID, incidentID, by uuid.UUID, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update incidents set manager_escalated_at = $2, manager_escalated_by = $3, updated_at = now()
			where id = $1`, incidentID, at, by)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// --- Trusted activity --------------------------------------------------------

// ErrTrustedExists is a second live entry for the same destination and
// policy scope.
var ErrTrustedExists = errors.New("store: that destination is already trusted for that scope")

// TrustedActivity is one destination whose events open no incident.
type TrustedActivity struct {
	ID               uuid.UUID  `json:"id"`
	Destination      string     `json:"destination,omitempty"`
	DestinationGroup string     `json:"destination_group,omitempty"`
	PolicyID         *uuid.UUID `json:"policy_id,omitempty"`
	// PolicyName is the policy's current name; empty when it is gone.
	PolicyName     string     `json:"policy_name,omitempty"`
	Note           string     `json:"note,omitempty"`
	EventsKept     int64      `json:"events_kept"`
	LastKeptAt     *time.Time `json:"last_kept_at,omitempty"`
	CreatedByEmail string     `json:"created_by_email,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	RemovedAt      *time.Time `json:"removed_at,omitempty"`
	RemovedByEmail string     `json:"removed_by_email,omitempty"`
}

const trustedColumns = `
	t.id, coalesce(t.destination, ''), coalesce(t.destination_group, ''), t.policy_id,
	coalesce(p.name, ''), coalesce(t.note, ''), t.events_kept, t.last_kept_at,
	coalesce(cb.email, ''), t.created_at, t.removed_at, coalesce(rb.email, '')
	from trusted_activity t
	left join policies p on p.id = t.policy_id
	left join users cb on cb.id = t.created_by
	left join users rb on rb.id = t.removed_by`

func scanTrusted(row pgx.Row) (TrustedActivity, error) {
	var t TrustedActivity
	err := row.Scan(&t.ID, &t.Destination, &t.DestinationGroup, &t.PolicyID,
		&t.PolicyName, &t.Note, &t.EventsKept, &t.LastKeptAt,
		&t.CreatedByEmail, &t.CreatedAt, &t.RemovedAt, &t.RemovedByEmail)
	return t, err
}

// ListTrustedActivity returns the live entries, then the removed ones when
// asked for, newest first within each.
func (db *DB) ListTrustedActivity(ctx context.Context, tenantID uuid.UUID, includeRemoved bool) ([]TrustedActivity, error) {
	out := []TrustedActivity{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+trustedColumns+`
			where $1 or t.removed_at is null
			order by (t.removed_at is null) desc, t.created_at desc
			limit 500`, includeRemoved)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanTrusted(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list trusted activity: %w", err)
	}
	return out, nil
}

// GetTrustedActivity reads one entry; pgx.ErrNoRows when absent.
func (db *DB) GetTrustedActivity(ctx context.Context, tenantID, id uuid.UUID) (TrustedActivity, error) {
	var out TrustedActivity
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanTrusted(tx.QueryRow(ctx, `select `+trustedColumns+` where t.id = $1`, id))
		return err
	})
	return out, err
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreateTrustedActivity adds an entry. Exactly one of Destination and
// DestinationGroup is set by the caller; the schema refuses anything else.
func (db *DB) CreateTrustedActivity(ctx context.Context, tenantID uuid.UUID, t TrustedActivity, by uuid.UUID) (TrustedActivity, error) {
	id := NewID()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into trusted_activity (id, tenant_id, destination, destination_group, policy_id, note, created_by)
			values ($1, $2, $3, $4, $5, $6, $7)`,
			id, tenantID, nullable(t.Destination), nullable(t.DestinationGroup), t.PolicyID,
			nullable(t.Note), by)
		return err
	})
	if isUniqueViolation(err) {
		return TrustedActivity{}, ErrTrustedExists
	}
	if err != nil {
		return TrustedActivity{}, fmt.Errorf("store: create trusted activity: %w", err)
	}
	return db.GetTrustedActivity(ctx, tenantID, id)
}

// RemoveTrustedActivity stops an entry from keeping events out of the queue.
// The row stays, with its count; pgx.ErrNoRows when there is no live entry.
func (db *DB) RemoveTrustedActivity(ctx context.Context, tenantID, id, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update trusted_activity set removed_at = now(), removed_by = $2
			where id = $1 and removed_at is null`, id, by)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RestoreTrustedActivity puts a removed entry back. ErrTrustedExists when a
// live entry for the same scope was added since; pgx.ErrNoRows when there is
// no removed entry with that id.
func (db *DB) RestoreTrustedActivity(ctx context.Context, tenantID, id uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update trusted_activity set removed_at = null, removed_by = null
			where id = $1 and removed_at is not null`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
	if isUniqueViolation(err) {
		return ErrTrustedExists
	}
	return err
}

// keptByTrustedActivity decides, inside the ingest transaction, whether a
// live trusted-activity entry covers this event, and if so counts it.
//
// Matching is on the host the event went to, read from destination_detail,
// with the endpoint's own host-pattern rule (policy.DomainMatches). A group
// matches through its host patterns only, never its kind tag: a tag would
// trust every destination of that kind, which is far wider than anyone
// adding one destination to a list that silences the queue means. An event
// whose detail is a serial or a path matches no host pattern, so removable
// media and shares are never trusted by accident.
func keptByTrustedActivity(ctx context.Context, tx pgx.Tx, ev IncomingEvent) (*uuid.UUID, error) {
	host := strings.ToLower(strings.TrimSpace(ev.DestinationDetail))
	if host == "" {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `
		select t.id, coalesce(t.destination, ''), coalesce(g.domains, '{}')
		from trusted_activity t
		left join destination_groups g on t.destination_group is not null and g.slug = t.destination_group
		where t.removed_at is null
		  and (t.policy_id is null or t.policy_id = $1)
		order by t.policy_id is null, t.created_at`, ev.PolicyID)
	if err != nil {
		return nil, fmt.Errorf("trusted activity: %w", err)
	}
	var match *uuid.UUID
	for rows.Next() {
		var (
			id      uuid.UUID
			pattern string
			domains []string
		)
		if err := rows.Scan(&id, &pattern, &domains); err != nil {
			rows.Close()
			return nil, fmt.Errorf("trusted activity: %w", err)
		}
		if match != nil {
			continue
		}
		if TrustedHostMatches(pattern, domains, host) {
			match = &id
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("trusted activity: %w", err)
	}
	if match == nil {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `
		update trusted_activity set events_kept = events_kept + 1, last_kept_at = now()
		where id = $1`, *match); err != nil {
		return nil, fmt.Errorf("count trusted activity: %w", err)
	}
	return match, nil
}

// TrustedHostMatches is the trusted-activity rule for one entry: its own
// host pattern, or any of its group's.
func TrustedHostMatches(pattern string, groupDomains []string, host string) bool {
	if pattern != "" && policy.DomainMatches(pattern, host) {
		return true
	}
	for _, d := range groupDomains {
		if policy.DomainMatches(d, host) {
			return true
		}
	}
	return false
}

// --- Tuning ------------------------------------------------------------------

// DetectorRange is what one detector reported across an incident's events.
type DetectorRange struct {
	MinCount      int
	MaxCount      int
	MinConfidence float64
	MaxConfidence float64
}

// ResolvedIncident is one closed incident, reduced to what tuning reads:
// the verdict, what the analyst blamed, what each detector reported and
// where the events went.
type ResolvedIncident struct {
	ID         uuid.UUID
	PolicyID   uuid.UUID
	Resolution string
	FPDetector string
	FPCause    string
	Detectors  map[string]DetectorRange
	// Hosts are the distinct host-bearing destinations of its events.
	Hosts []string
}

// maxTuningIncidents bounds the read. Tuning wants the shape of the recent
// past, and the most recent few thousand verdicts give it.
const maxTuningIncidents = 5000

// ResolvedIncidentsSince returns the incidents resolved since a time that
// carry a policy, newest first, with their detectors and destinations.
func (db *DB) ResolvedIncidentsSince(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]ResolvedIncident, error) {
	var out []ResolvedIncident
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, policy_id, resolution, coalesce(fp_detector, ''), coalesce(fp_cause, '')
			from incidents
			where status in ('resolved', 'closed') and resolution is not null
			  and policy_id is not null and resolved_at >= $1
			order by resolved_at desc
			limit $2`, since, maxTuningIncidents)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ResolvedIncident, error) {
			r := ResolvedIncident{Detectors: map[string]DetectorRange{}}
			err := row.Scan(&r.ID, &r.PolicyID, &r.Resolution, &r.FPDetector, &r.FPCause)
			return r, err
		})
		if err != nil || len(out) == 0 {
			return err
		}
		index := make(map[uuid.UUID]int, len(out))
		ids := make([]uuid.UUID, len(out))
		for i, r := range out {
			index[r.ID], ids[i] = i, r.ID
		}

		// What each detector reported, per incident. matches is
		// {"aadhaar": {"count": 3, "confidence": 0.9}}, written by ingest.
		mrows, err := tx.Query(ctx, `
			select e.incident_id, m.key,
			       min(coalesce((m.value->>'count')::int, 0)), max(coalesce((m.value->>'count')::int, 0)),
			       min(coalesce((m.value->>'confidence')::float8, 0)), max(coalesce((m.value->>'confidence')::float8, 0))
			from events e
			cross join lateral jsonb_each(
			    case when jsonb_typeof(e.matches) = 'object' then e.matches else '{}'::jsonb end) m
			where e.incident_id = any($1) and jsonb_typeof(m.value) = 'object'
			group by e.incident_id, m.key`, ids)
		if err != nil {
			return err
		}
		for mrows.Next() {
			var (
				id  uuid.UUID
				det string
				rg  DetectorRange
			)
			if err := mrows.Scan(&id, &det, &rg.MinCount, &rg.MaxCount, &rg.MinConfidence, &rg.MaxConfidence); err != nil {
				mrows.Close()
				return err
			}
			out[index[id]].Detectors[det] = rg
		}
		mrows.Close()
		if err := mrows.Err(); err != nil {
			return err
		}

		hrows, err := tx.Query(ctx, `
			select distinct e.incident_id, lower(e.destination_detail)
			from events e
			where e.incident_id = any($1)
			  and e.destination_kind = any($2)
			  and coalesce(e.destination_detail, '') <> ''`, ids, hostKinds())
		if err != nil {
			return err
		}
		for hrows.Next() {
			var (
				id   uuid.UUID
				host string
			)
			if err := hrows.Scan(&id, &host); err != nil {
				hrows.Close()
				return err
			}
			out[index[id]].Hosts = append(out[index[id]].Hosts, host)
		}
		hrows.Close()
		return hrows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: resolved incidents: %w", err)
	}
	return out, nil
}

// hostKinds are the destination kinds whose detail is a hostname.
func hostKinds() []string {
	var out []string
	for _, k := range policy.DestinationKinds {
		if policy.KindCarriesHost(k) {
			out = append(out, k)
		}
	}
	return out
}

// WarningResponse is how people answered one warn or justify policy.
type WarningResponse struct {
	PolicyID uuid.UUID `json:"policy_id"`
	Verdict  string    `json:"verdict"`
	// Prompts is every time the policy asked. Proceeded went ahead (a warn
	// that was dismissed, or a justify answered with a reason); Cancelled
	// stopped there (declined, or let the prompt lapse). Justified is the
	// part of Proceeded that wrote a reason.
	Prompts   int `json:"prompts"`
	Proceeded int `json:"proceeded"`
	Cancelled int `json:"cancelled"`
	Justified int `json:"justified"`
}

// JustificationReason is one reason people gave, counted. Grouped on the
// trimmed, lower-cased text, so "client request" and "Client request " are
// one line.
type JustificationReason struct {
	PolicyID uuid.UUID `json:"policy_id"`
	Reason   string    `json:"reason"`
	Count    int       `json:"count"`
}

// WarningResponses reads, from the events already recorded, how people
// answered warn and justify prompts since a time: per policy, and the top
// five reasons each. Counts only; no names.
func (db *DB) WarningResponses(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]WarningResponse, []JustificationReason, error) {
	var (
		responses []WarningResponse
		reasons   []JustificationReason
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select policy_id, verdict, count(*),
			       count(*) filter (where not justification_declined),
			       count(*) filter (where justification_declined),
			       count(*) filter (where not justification_declined and coalesce(justification, '') <> '')
			from events
			where occurred_at >= $1 and verdict in ('warn', 'justify') and policy_id is not null
			group by policy_id, verdict
			order by count(*) desc`, since)
		if err != nil {
			return err
		}
		responses, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (WarningResponse, error) {
			var w WarningResponse
			err := row.Scan(&w.PolicyID, &w.Verdict, &w.Prompts, &w.Proceeded, &w.Cancelled, &w.Justified)
			return w, err
		})
		if err != nil {
			return err
		}

		rows, err = tx.Query(ctx, `
			select policy_id, reason, n from (
			    select policy_id, left(lower(btrim(justification)), 200) as reason, count(*) as n,
			           row_number() over (partition by policy_id order by count(*) desc,
			                              left(lower(btrim(justification)), 200)) as rank
			    from events
			    where occurred_at >= $1 and verdict in ('warn', 'justify') and policy_id is not null
			      and not justification_declined and btrim(coalesce(justification, '')) <> ''
			    group by policy_id, left(lower(btrim(justification)), 200)
			) ranked
			where rank <= 5
			order by policy_id, n desc, reason`, since)
		if err != nil {
			return err
		}
		reasons, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (JustificationReason, error) {
			var j JustificationReason
			err := row.Scan(&j.PolicyID, &j.Reason, &j.Count)
			return j, err
		})
		return err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("store: warning responses: %w", err)
	}
	return responses, reasons, nil
}

// PolicyRuleDoc is the part of a stored policy document tuning reads.
type PolicyRuleDoc struct {
	Match  policy.Condition `json:"match"`
	Action policy.Action    `json:"action"`
}

// ParsePolicyRule decodes a stored document; a document that does not decode
// is an empty rule, never an error -- tuning then simply has fewer facts.
func ParsePolicyRule(doc []byte) PolicyRuleDoc {
	var d PolicyRuleDoc
	_ = json.Unmarshal(doc, &d)
	return d
}
