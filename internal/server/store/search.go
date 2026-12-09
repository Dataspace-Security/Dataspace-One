package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SearchQuery is one command-palette lookup.
type SearchQuery struct {
	// Text is what the person typed, already trimmed. Matched case-insensitively
	// as a substring of every searchable column; a prefix match sorts first.
	Text string
	// Limit caps every group separately. The palette shows five per group and
	// the handler never asks for more; the store still bounds it.
	Limit int
	// Users says whether to search console accounts at all. The page a user
	// result opens is owner/admin-only, and a result the caller cannot open is
	// worse than no result -- see the handler for the role rule.
	Users bool
}

type SearchDevice struct {
	ID       uuid.UUID
	Hostname string
	// User is the actor on the device's most recent event, or empty: a device
	// has no owner column, and the last person seen on it is what an analyst
	// typing a hostname wants beside it.
	User string
	// Status is "retired", else the device's mode: monitor or enforce.
	Status string
}

type SearchUser struct {
	ID          uuid.UUID
	Email       string
	DisplayName string
	Role        string
}

type SearchIncident struct {
	ID uuid.UUID
	// Number is the per-tenant record number (INC-0006); 0 when unnumbered.
	Number    int64
	Severity  string
	Channel   string
	RiskScore int
	Status    string
	User      string
}

type SearchPolicy struct {
	ID       uuid.UUID
	Name     string
	Severity string
	Enabled  bool
}

type SearchDataset struct {
	ID      uuid.UUID
	Name    string
	Records int
}

// SearchResults holds at most Limit rows per group. Slices are never nil so
// the response always carries every group, empty or not.
type SearchResults struct {
	// Exact is set when the text named one thing outright -- a device's full
	// hostname or an incident id -- and only that group is populated.
	Exact     bool
	Devices   []SearchDevice
	Users     []SearchUser
	Incidents []SearchIncident
	Policies  []SearchPolicy
	Datasets  []SearchDataset
}

const searchMaxLimit = 50

// escapeLike makes user text safe inside a LIKE pattern. Without it "%"
// matches every row and "_" matches any character, which turns a palette
// into a way to list a table.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// Search looks the text up across the tenant's devices, users, incidents,
// policies and datasets, case-insensitively, by substring.
//
// Only identifying columns are searched: hostnames, emails, names, an
// incident's actor and channel. Event contents, matches and evidence are
// never touched here -- they are behind their own grant (see
// handleEventEvidence) and a search box must not become a way around it.
//
// An exact hit short-circuits: a full hostname, or a UUID that is an incident
// id, returns that one thing alone. Pasting an id from a ticket should land
// on the incident, not on five things that happen to share a prefix.
func (db *DB) Search(ctx context.Context, tenantID uuid.UUID, q SearchQuery) (SearchResults, error) {
	text := strings.TrimSpace(q.Text)
	limit := q.Limit
	if limit <= 0 || limit > searchMaxLimit {
		limit = 5
	}
	out := SearchResults{
		Devices:   []SearchDevice{},
		Users:     []SearchUser{},
		Incidents: []SearchIncident{},
		Policies:  []SearchPolicy{},
		Datasets:  []SearchDataset{},
	}
	if text == "" {
		return out, nil
	}
	sub := "%" + escapeLike(text) + "%"
	prefix := escapeLike(text) + "%"

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Short-circuits first. The queries are cheap and, when one hits, the
		// substring queries below are skipped entirely.
		if n, ok := IncidentNumberQuery(text); ok {
			found, err := searchIncidentByNumber(ctx, tx, n)
			if err != nil {
				return err
			}
			if found != nil {
				out.Exact = true
				out.Incidents = append(out.Incidents, *found)
				return nil
			}
		}
		if id, err := uuid.Parse(text); err == nil {
			found, err := searchIncidentByID(ctx, tx, id)
			if err != nil {
				return err
			}
			if found != nil {
				out.Exact = true
				out.Incidents = append(out.Incidents, *found)
				return nil
			}
		}
		exact, err := searchDevices(ctx, tx, `lower(d.hostname) = lower($1)`, text, prefix, 1)
		if err != nil {
			return err
		}
		if len(exact) == 1 {
			out.Exact = true
			out.Devices = exact
			return nil
		}

		// The last person seen on a device is matched too, so typing a name
		// finds that person's laptops, not only their incidents.
		if out.Devices, err = searchDevices(ctx, tx,
			`(d.hostname ilike $1 escape '\' or d.machine_id ilike $1 escape '\' or lu.actor_user ilike $1 escape '\')`, sub, prefix, limit); err != nil {
			return err
		}
		if q.Users {
			if out.Users, err = searchUsers(ctx, tx, sub, prefix, limit); err != nil {
				return err
			}
		}
		numPrefix, anyNumbered := IncidentNumberPrefix(text)
		if out.Incidents, err = searchIncidents(ctx, tx, sub, prefix, numPrefix, anyNumbered, limit); err != nil {
			return err
		}
		if out.Policies, err = searchPolicies(ctx, tx, sub, prefix, limit); err != nil {
			return err
		}
		out.Datasets, err = searchDatasets(ctx, tx, sub, prefix, limit)
		return err
	})
	if err != nil {
		return SearchResults{}, fmt.Errorf("store: search: %w", err)
	}
	return out, nil
}

// searchDevices runs the device query with the given where clause. $1 is the
// match argument, $2 the prefix pattern used for ranking, $3 the limit.
func searchDevices(ctx context.Context, tx pgx.Tx, where, arg, prefix string, limit int) ([]SearchDevice, error) {
	// lu is the device's last seen person; the where clause may match on it.
	// One indexed lookup per device (events_device_idx).
	rows, err := tx.Query(ctx, `
		select d.id, d.hostname, d.mode, d.retired_at is not null,
		       coalesce(lu.actor_user, '')
		from devices d
		left join lateral (select e.actor_user from events e
		                   where e.tenant_id = d.tenant_id and e.device_id = d.id
		                     and e.actor_user is not null
		                   order by e.occurred_at desc limit 1) lu on true
		where `+where+`
		order by (d.hostname ilike $2 escape '\') desc, d.retired_at nulls first, d.hostname
		limit $3`, arg, prefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []SearchDevice{}
	for rows.Next() {
		var (
			d       SearchDevice
			retired bool
		)
		if err := rows.Scan(&d.ID, &d.Hostname, &d.Status, &retired, &d.User); err != nil {
			return nil, err
		}
		if retired {
			d.Status = "retired"
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func searchUsers(ctx context.Context, tx pgx.Tx, sub, prefix string, limit int) ([]SearchUser, error) {
	// Service accounts are excluded for the same reason ListUsers excludes
	// them: they are not people, and the page this opens lists people.
	rows, err := tx.Query(ctx, `
		select id, email, coalesce(display_name, ''), role
		from users
		where not is_service_account
		  and (email ilike $1 escape '\' or display_name ilike $1 escape '\')
		order by (email ilike $2 escape '\') desc, email
		limit $3`, sub, prefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []SearchUser{}
	for rows.Next() {
		var u SearchUser
		if err := rows.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Role); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// incidentNumberPattern is an incident's record number as the console
// prints it, "INC-0006", or typed loosely: "inc-6", "INC 6", "inc6".
var incidentNumberPattern = regexp.MustCompile(`(?i)^inc[\s-]?0*([1-9][0-9]{0,17})$`)

// IncidentNumberQuery reports whether text names an incident by its record
// number, and which.
func IncidentNumberQuery(text string) (int64, bool) {
	m := incidentNumberPattern.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func searchIncidentByNumber(ctx context.Context, tx pgx.Tx, n int64) (*SearchIncident, error) {
	var i SearchIncident
	err := tx.QueryRow(ctx, `
		select id, coalesce(number, 0), severity, coalesce(channel, ''), risk_score, status, coalesce(user_ref, '')
		from incidents where number = $1`, n,
	).Scan(&i.ID, &i.Number, &i.Severity, &i.Channel, &i.RiskScore, &i.Status, &i.User)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &i, nil
}

func searchIncidentByID(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*SearchIncident, error) {
	var i SearchIncident
	err := tx.QueryRow(ctx, `
		select id, coalesce(number, 0), severity, coalesce(channel, ''), risk_score, status, coalesce(user_ref, '')
		from incidents where id = $1`, id,
	).Scan(&i.ID, &i.Number, &i.Severity, &i.Channel, &i.RiskScore, &i.Status, &i.User)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &i, nil
}

// incidentPartialNumberPattern is a record number typed only in part:
// "INC", "INC-", "0004", "inc-00", "12".
var incidentPartialNumberPattern = regexp.MustCompile(`(?i)^(inc)?[\s-]?0*([0-9]{0,18})$`)

// IncidentNumberPrefix reads text as the start of an incident record number.
// digits is the number's leading digits without zero padding ("0004" -> "4");
// all is set when the text is just the "INC" prefix, which every numbered
// incident shares. Both are empty/false when the text is not number-shaped.
func IncidentNumberPrefix(text string) (digits string, all bool) {
	t := strings.TrimSpace(text)
	m := incidentPartialNumberPattern.FindStringSubmatch(t)
	if m == nil {
		return "", false
	}
	if m[2] != "" {
		return m[2], false
	}
	// Only zeros or only the prefix: "INC" / "INC-" / "inc-000" name every
	// numbered incident; a bare "0" or "-" names nothing.
	return "", m[1] != ""
}

func searchIncidents(ctx context.Context, tx pgx.Tx, sub, prefix, numPrefix string, anyNumbered bool, limit int) ([]SearchIncident, error) {
	// The id is matched by prefix only: the first characters of an id is what
	// someone reads off a ticket or a chat message. The actor, channel and
	// severity are the words an analyst would type. A record number typed in
	// part ("INC", "0004") matches by its leading digits, the exact number
	// first. Nothing from the events behind the incident is consulted.
	rows, err := tx.Query(ctx, `
		select i.id, coalesce(i.number, 0), i.severity, coalesce(i.channel, ''), i.risk_score, i.status, coalesce(i.user_ref, '')
		from incidents i
		where i.user_ref ilike $1 escape '\'
		   or i.id::text ilike $2 escape '\'
		   or i.channel ilike $2 escape '\'
		   or i.severity ilike $2 escape '\'
		   or ($5 and i.number is not null)
		   or ($4 <> '' and i.number::text like $4 || '%')
		order by ($4 <> '' and i.number::text = $4) desc,
		         (i.user_ref ilike $2 escape '\') desc,
		         (i.status not in ('resolved', 'closed')) desc, i.risk_score desc, i.last_seen desc
		limit $3`, sub, prefix, limit, numPrefix, anyNumbered)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []SearchIncident{}
	for rows.Next() {
		var i SearchIncident
		if err := rows.Scan(&i.ID, &i.Number, &i.Severity, &i.Channel, &i.RiskScore, &i.Status, &i.User); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func searchPolicies(ctx context.Context, tx pgx.Tx, sub, prefix string, limit int) ([]SearchPolicy, error) {
	rows, err := tx.Query(ctx, `
		select id, name, severity, enabled
		from policies
		where name ilike $1 escape '\'
		order by (name ilike $2 escape '\') desc, eval_order, id
		limit $3`, sub, prefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []SearchPolicy{}
	for rows.Next() {
		var p SearchPolicy
		if err := rows.Scan(&p.ID, &p.Name, &p.Severity, &p.Enabled); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func searchDatasets(ctx context.Context, tx pgx.Tx, sub, prefix string, limit int) ([]SearchDataset, error) {
	// Names only. The index itself is a Bloom filter of hashed customer
	// records and there is nothing in it to search even if one wanted to.
	rows, err := tx.Query(ctx, `
		select id, name, records
		from edm_datasets
		where name ilike $1 escape '\'
		order by (name ilike $2 escape '\') desc, name
		limit $3`, sub, prefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []SearchDataset{}
	for rows.Next() {
		var d SearchDataset
		if err := rows.Scan(&d.ID, &d.Name, &d.Records); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
