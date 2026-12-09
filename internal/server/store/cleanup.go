package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Clean-up tasks: a data-at-rest finding turned into something its owner is
// asked to do -- delete the file, move it to an approved store, or encrypt
// it (0111_integrations_and_playbooks.sql).

// Clean-up actions and statuses.
const (
	CleanupDelete  = "delete"
	CleanupMove    = "move"
	CleanupEncrypt = "encrypt"

	CleanupOpen      = "open"
	CleanupDone      = "done"
	CleanupDismissed = "dismissed"
	// CleanupKept is the owner's answer "I need this file, and here is why"
	// (0550): the justification is on the task and the file stays.
	CleanupKept = "kept"
)

// CleanupTask is one file its owner is asked to deal with.
type CleanupTask struct {
	ID        uuid.UUID  `json:"id"`
	TenantID  uuid.UUID  `json:"-"`
	FindingID *uuid.UUID `json:"finding_id,omitempty"`
	DeviceID  uuid.UUID  `json:"device_id"`
	Hostname  string     `json:"hostname"`
	Path      string     `json:"path"`
	// DataTypes are detector, dataset and fingerprint names: what kind of
	// data the scan found, never a value.
	DataTypes   []string   `json:"data_types"`
	Label       string     `json:"label"`
	Action      string     `json:"action"`
	Status      string     `json:"status"`
	OwnerRef    string     `json:"owner_ref,omitempty"`
	OwnerEmail  string     `json:"owner_email,omitempty"`
	NotifiedAt  *time.Time `json:"notified_at,omitempty"`
	NotifyError string     `json:"notify_error,omitempty"`
	Note        string     `json:"note,omitempty"`
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
	ResolvedVia string     `json:"resolved_via,omitempty"`
	ResolvedBy  string     `json:"resolved_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	// FilePresent is false once a later scan no longer found the file.
	FilePresent bool `json:"file_present"`
	// DeadlineAt is when the owner should have answered by (0550);
	// EscalatedAt is when an administrator was told they had not.
	// Justification is the owner's reason for keeping the file.
	DeadlineAt    *time.Time `json:"deadline_at,omitempty"`
	EscalatedAt   *time.Time `json:"escalated_at,omitempty"`
	Justification string     `json:"justification,omitempty"`

	// LinkNonce is mixed into the owner's link, so a new link retires the
	// old one. Never serialised.
	LinkNonce []byte `json:"-"`
}

const cleanupColumns = `t.id, t.tenant_id, t.finding_id, t.device_id, t.hostname, t.path, t.data_types,
	t.label, t.action, t.status, t.owner_ref, coalesce(t.owner_email, ''), t.notified_at,
	coalesce(t.notify_error, ''), coalesce(t.note, ''), t.resolved_at, coalesce(t.resolved_via, ''),
	coalesce(u.email, ''), t.created_at, t.finding_id is not null, t.link_nonce,
	t.deadline_at, t.escalated_at, coalesce(t.justification, '')`

const cleanupFrom = ` from cleanup_tasks t left join users u on u.id = t.resolved_by `

func scanCleanupTask(row pgx.Row) (CleanupTask, error) {
	var c CleanupTask
	err := row.Scan(&c.ID, &c.TenantID, &c.FindingID, &c.DeviceID, &c.Hostname, &c.Path, &c.DataTypes,
		&c.Label, &c.Action, &c.Status, &c.OwnerRef, &c.OwnerEmail, &c.NotifiedAt,
		&c.NotifyError, &c.Note, &c.ResolvedAt, &c.ResolvedVia,
		&c.ResolvedBy, &c.CreatedAt, &c.FilePresent, &c.LinkNonce,
		&c.DeadlineAt, &c.EscalatedAt, &c.Justification)
	return c, err
}

// ValidCleanupAction reports whether a is a suggested action the schema takes.
func ValidCleanupAction(a string) bool {
	return a == CleanupDelete || a == CleanupMove || a == CleanupEncrypt
}

// DataTypesOf names what a finding found: its detectors, the exact-match
// datasets, and fingerprinted documents. Sorted, deduplicated, no values.
func DataTypesOf(f Finding) []string {
	seen := map[string]bool{}
	var counts map[string]json.RawMessage
	if json.Unmarshal(f.Matches, &counts) == nil {
		for k := range counts {
			seen[k] = true
		}
	}
	var datasets []struct {
		Dataset string `json:"dataset"`
	}
	if json.Unmarshal(f.Datasets, &datasets) == nil {
		for _, d := range datasets {
			if d.Dataset != "" {
				seen["dataset:"+d.Dataset] = true
			}
		}
	}
	var prints []struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(f.Fingerprints, &prints) == nil {
		for _, p := range prints {
			if p.Name != "" {
				seen["document:"+p.Name] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FindingsByID reads the named findings; ids from another tenant simply do
// not come back.
func (db *DB) FindingsByID(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]Finding, error) {
	var out []Finding
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select f.id, f.device_id, coalesce(d.hostname, ''), f.path, f.size_bytes,
			       f.modified_at, f.label, f.matches, f.datasets, f.fingerprints, f.truncated,
			       f.first_seen, f.last_seen, f.user_applied
			from discovery_findings f
			left join devices d on d.id = f.device_id
			where f.id = any($1)
			order by f.path`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x Finding
			if err := rows.Scan(&x.ID, &x.DeviceID, &x.Hostname, &x.Path, &x.SizeBytes,
				&x.ModifiedAt, &x.Label, &x.Matches, &x.Datasets, &x.Fingerprints, &x.Truncated,
				&x.FirstSeen, &x.LastSeen, &x.UserApplied); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// CreateCleanupTask opens a task for one finding. created is false when the
// file already has an open task, which is returned instead.
func (db *DB) CreateCleanupTask(ctx context.Context, tenantID uuid.UUID, f Finding, action, ownerRef, ownerEmail string, by *uuid.UUID) (CleanupTask, bool, error) {
	if !ValidCleanupAction(action) {
		return CleanupTask{}, false, fmt.Errorf("store: %q is not a clean-up action", action)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return CleanupTask{}, false, err
	}
	var (
		t       CleanupTask
		created bool
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			insert into cleanup_tasks (id, tenant_id, finding_id, device_id, hostname, path, data_types,
			                           label, action, owner_ref, owner_email, link_nonce, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, nullif($11, ''), $12, $13)
			on conflict (tenant_id, device_id, path) where status = 'open' do nothing
			returning id`,
			NewID(), tenantID, f.ID, f.DeviceID, f.Hostname, f.Path, DataTypesOf(f),
			f.Label, action, ownerRef, ownerEmail, nonce, by).Scan(&id)
		switch {
		case err == nil:
			created = true
		case errors.Is(err, pgx.ErrNoRows):
			err = tx.QueryRow(ctx, `select id from cleanup_tasks
				where device_id = $1 and path = $2 and status = 'open'`, f.DeviceID, f.Path).Scan(&id)
		}
		if err != nil {
			return err
		}
		t, err = scanCleanupTask(tx.QueryRow(ctx, `select `+cleanupColumns+cleanupFrom+`where t.id = $1`, id))
		return err
	})
	if err != nil {
		return CleanupTask{}, false, fmt.Errorf("store: create clean-up task: %w", err)
	}
	return t, created, nil
}

// GetCleanupTask reads one task; pgx.ErrNoRows when the tenant has none.
func (db *DB) GetCleanupTask(ctx context.Context, tenantID, id uuid.UUID) (CleanupTask, error) {
	var t CleanupTask
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		t, err = scanCleanupTask(tx.QueryRow(ctx, `select `+cleanupColumns+cleanupFrom+`where t.id = $1`, id))
		return err
	})
	return t, err
}

// CleanupFilter narrows the task list.
type CleanupFilter struct {
	Status   string
	DeviceID *uuid.UUID
	Limit    int
}

// ListCleanupTasks returns tasks, newest first.
func (db *DB) ListCleanupTasks(ctx context.Context, tenantID uuid.UUID, f CleanupFilter) ([]CleanupTask, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	var out []CleanupTask
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+cleanupColumns+cleanupFrom+`
			where ($1 = '' or t.status = $1) and ($2::uuid is null or t.device_id = $2)
			order by t.created_at desc
			limit $3`, f.Status, f.DeviceID, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanCleanupTask(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// CleanupCounts is how many tasks are in each status.
func (db *DB) CleanupCounts(ctx context.Context, tenantID uuid.UUID) (map[string]int, error) {
	out := map[string]int{CleanupOpen: 0, CleanupDone: 0, CleanupDismissed: 0}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select status, count(*) from cleanup_tasks group by status`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			var n int
			if err := rows.Scan(&s, &n); err != nil {
				return err
			}
			out[s] = n
		}
		return rows.Err()
	})
	return out, err
}

// ErrCleanupNotOpen is a change to a task that is no longer open, from the
// owner's link (the console may reopen one).
var ErrCleanupNotOpen = errors.New("store: that clean-up task is no longer open")

// SetCleanupTaskStatus moves a task. via is owner, console or rescan; by is
// the console user, nil otherwise. requireOpen refuses a task already closed
// -- the owner's link, which must not reopen what security dismissed.
func (db *DB) SetCleanupTaskStatus(ctx context.Context, tenantID, id uuid.UUID, status, via string, by *uuid.UUID, note string, requireOpen bool) (CleanupTask, error) {
	switch status {
	case CleanupOpen, CleanupDone, CleanupDismissed:
	default:
		return CleanupTask{}, fmt.Errorf("store: %q is not a clean-up status", status)
	}
	var t CleanupTask
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update cleanup_tasks
			set status = $2,
			    resolved_at  = case when $2 = 'open' then null else now() end,
			    resolved_via = case when $2 = 'open' then null else $3 end,
			    resolved_by  = case when $2 = 'open' then null else $4::uuid end,
			    note = coalesce(nullif($5, ''), note)
			where id = $1 and (not $6 or status = 'open')`,
			id, status, via, by, clip(note, 1000), requireOpen)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from cleanup_tasks where id = $1)`, id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return pgx.ErrNoRows
			}
			return ErrCleanupNotOpen
		}
		t, err = scanCleanupTask(tx.QueryRow(ctx, `select `+cleanupColumns+cleanupFrom+`where t.id = $1`, id))
		return err
	})
	return t, err
}

// RotateCleanupLinkNonce mints a fresh nonce for a task about to be sent a
// link, retiring every earlier link, and returns the task as it now stands.
func (db *DB) RotateCleanupLinkNonce(ctx context.Context, tenantID, id uuid.UUID) (CleanupTask, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return CleanupTask{}, err
	}
	var t CleanupTask
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `update cleanup_tasks set link_nonce = $2 where id = $1`, id, nonce); err != nil {
			return err
		}
		var err error
		t, err = scanCleanupTask(tx.QueryRow(ctx, `select `+cleanupColumns+cleanupFrom+`where t.id = $1`, id))
		return err
	})
	return t, err
}

// SetCleanupTaskOwner records who a task's file belongs to, as matched.
func (db *DB) SetCleanupTaskOwner(ctx context.Context, tenantID, id uuid.UUID, ownerRef, ownerEmail string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update cleanup_tasks set owner_ref = $2, owner_email = nullif($3, '') where id = $1`,
			id, ownerRef, ownerEmail)
		return err
	})
}

// RecordCleanupNotified stores the outcome of emailing the owner: reason
// empty is a sent email.
func (db *DB) RecordCleanupNotified(ctx context.Context, tenantID, id uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update cleanup_tasks
			set notified_at  = case when $2 = '' then now() else notified_at end,
			    notify_error = nullif($2, '')
			where id = $1`, id, clip(reason, 500))
		return err
	})
}

// CleanupLinkKey returns the tenant's sealed link key, creating it from
// fresh (already sealed by the caller) when there is none. Two callers
// racing both read back the one that won.
func (db *DB) CleanupLinkKey(ctx context.Context, tenantID uuid.UUID, fresh func() ([]byte, error)) ([]byte, error) {
	var sealed []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select key_sealed from cleanup_link_keys where tenant_id = $1`, tenantID).Scan(&sealed)
		if err == nil || !errors.Is(err, pgx.ErrNoRows) || fresh == nil {
			return err
		}
		next, err := fresh()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into cleanup_link_keys (tenant_id, key_sealed) values ($1, $2)
			on conflict (tenant_id) do nothing`, tenantID, next); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select key_sealed from cleanup_link_keys where tenant_id = $1`, tenantID).Scan(&sealed)
	})
	return sealed, err
}

// --- Who a file or an event belongs to ------------------------------------------

// AccountForUserRef finds the console account a user reference names, by
// the matching the triage escalation uses (ManagerForSubject): an address
// matches an account's address; a logon name (CORP\priya, or a bare priya)
// matches the local part of exactly one account's address. Anything
// ambiguous matches nobody -- emailing the wrong person is worse than
// emailing nobody.
func (db *DB) AccountForUserRef(ctx context.Context, tenantID uuid.UUID, userRef string) (SubjectManager, error) {
	var candidates []SubjectManager
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		candidates, err = subjectAccounts(ctx, tx, userRef)
		return err
	})
	if err != nil {
		return SubjectManager{}, fmt.Errorf("store: account for user: %w", err)
	}
	if len(candidates) != 1 {
		return SubjectManager{}, ErrSubjectUnknown
	}
	return candidates[0], nil
}

// DeviceUserRef is the user a device's events most often name over the last
// thirty days: the person who uses the machine, as far as this product can
// tell. Empty when its events name nobody.
func (db *DB) DeviceUserRef(ctx context.Context, tenantID, deviceID uuid.UUID) (string, error) {
	var ref string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select actor_user from events
			where device_id = $1 and actor_user is not null and actor_user <> ''
			  and occurred_at > now() - interval '30 days'
			group by actor_user
			order by count(*) desc, max(occurred_at) desc
			limit 1`, deviceID).Scan(&ref)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return ref, err
}
