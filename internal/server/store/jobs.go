package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Background jobs (migration 0592). The queue semantics -- leases, priority,
// per-tenant fairness, dead letters -- live here in SQL so every replica
// agrees on them; internal/server/jobs is the worker loop on top.

// Job priorities. Higher runs first.
const (
	JobPriorityBackground = 0
	JobPriorityNormal     = 50
	JobPriorityUrgent     = 100
)

// ErrJobLeaseLost is a worker reporting on a job whose lease it no longer
// holds: the lease lapsed and another replica has taken the job.
var ErrJobLeaseLost = errors.New("store: job lease lost")

// Job is one background job.
type Job struct {
	ID          uuid.UUID       `json:"id"`
	TenantID    uuid.UUID       `json:"tenant_id"`
	Kind        string          `json:"kind"`
	Priority    int             `json:"priority"`
	Payload     json.RawMessage `json:"payload"`
	State       string          `json:"state"`
	Attempts    int             `json:"attempts"`
	MaxAttempts int             `json:"max_attempts"`
	RunAt       time.Time       `json:"run_at"`
	LeasedBy    string          `json:"leased_by,omitempty"`
	LastError   string          `json:"last_error,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

// NewJob describes a job to enqueue.
type NewJob struct {
	TenantID    uuid.UUID
	Kind        string
	Priority    int
	Payload     any
	RunAt       time.Time // zero: now
	MaxAttempts int       // zero: 5
}

// EnqueueJob adds a job in the tenant's scope and returns its id.
func (db *DB) EnqueueJob(ctx context.Context, j NewJob) (uuid.UUID, error) {
	id := NewID()
	payload, err := json.Marshal(j.Payload)
	if err != nil {
		return uuid.Nil, err
	}
	if j.Payload == nil {
		payload = []byte("{}")
	}
	if j.MaxAttempts <= 0 {
		j.MaxAttempts = 5
	}
	j.Priority = max(0, min(100, j.Priority))
	err = db.InTenant(ctx, j.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into background_jobs (id, tenant_id, kind, priority, payload, max_attempts, run_at)
			values ($1, $2, $3, $4, $5, $6, coalesce($7, now()))`,
			id, j.TenantID, j.Kind, j.Priority, payload, j.MaxAttempts, nullTime(j.RunAt))
		return err
	})
	return id, err
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ClaimJobs leases up to limit due jobs of the given kinds to holder.
//
// The order is the fairness rule. Due jobs are numbered within their tenant
// (by priority, then age); at most perTenant from each tenant are eligible
// this round; the eligible ones are taken by priority, then by that number,
// then by age. So a higher-priority job always goes first, and among equal
// priorities every tenant's first job goes before any tenant's second --
// a tenant with a backlog of thousands shares the workers round by round
// instead of holding them.
//
// A running job whose lease has lapsed is due again: its worker died. The
// claim is FOR UPDATE SKIP LOCKED, so replicas claiming at once split the
// work instead of colliding.
func (db *DB) ClaimJobs(ctx context.Context, holder string, kinds []string, lease time.Duration, limit, perTenant int) ([]Job, error) {
	if limit <= 0 {
		limit = 10
	}
	if perTenant <= 0 {
		perTenant = 2
	}
	var out []Job
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with due as (
				select id, tenant_id, priority, run_at, created_at,
				       row_number() over (partition by tenant_id order by priority desc, run_at, created_at) as nth
				from background_jobs
				where kind = any($1)
				  and ((state = 'queued' and run_at <= now())
				       or (state = 'running' and leased_until < now()))
			), picked as (
				select j.id from background_jobs j join due d on d.id = j.id
				where d.nth <= $4
				order by d.priority desc, d.nth, d.run_at, d.created_at
				limit $3
				for update of j skip locked
			)
			update background_jobs j
			set state = 'running', attempts = j.attempts + 1,
			    leased_until = now() + $2::interval, leased_by = $5
			from picked where j.id = picked.id
			returning j.id, j.tenant_id, j.kind, j.priority, j.payload, j.state, j.attempts,
			          j.max_attempts, j.run_at, j.leased_by, j.last_error, j.created_at`,
			kinds, lease.String(), limit, perTenant, holder)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j Job
			if err := rows.Scan(&j.ID, &j.TenantID, &j.Kind, &j.Priority, &j.Payload, &j.State, &j.Attempts,
				&j.MaxAttempts, &j.RunAt, &j.LeasedBy, &j.LastError, &j.CreatedAt); err != nil {
				return err
			}
			out = append(out, j)
		}
		return rows.Err()
	})
	// The update does not preserve the claim order; restore it so the worker
	// starts the most important job first.
	sortJobs(out)
	return out, err
}

func sortJobs(js []Job) {
	for i := 1; i < len(js); i++ {
		for k := i; k > 0 && js[k].Priority > js[k-1].Priority; k-- {
			js[k], js[k-1] = js[k-1], js[k]
		}
	}
}

// ExtendJobLease keeps a long job's lease alive. ErrJobLeaseLost when the
// job is no longer this holder's.
func (db *DB) ExtendJobLease(ctx context.Context, tenantID, id uuid.UUID, holder string, lease time.Duration) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update background_jobs set leased_until = now() + $3::interval
			where id = $1 and leased_by = $2 and state = 'running'`, id, holder, lease.String())
		if err == nil && tag.RowsAffected() == 0 {
			return ErrJobLeaseLost
		}
		return err
	})
}

// CompleteJob records success.
func (db *DB) CompleteJob(ctx context.Context, tenantID, id uuid.UUID, holder string, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update background_jobs
			set state = 'succeeded', result = $3, finished_at = now(), leased_until = null, last_error = ''
			where id = $1 and leased_by = $2 and state = 'running'`, id, holder, raw)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrJobLeaseLost
		}
		return err
	})
}

// FailJob records a failed attempt. The job is queued again after retryIn,
// or becomes 'dead' when it has used its attempts or permanent is true. dead
// reports which.
func (db *DB) FailJob(ctx context.Context, tenantID, id uuid.UUID, holder, reason string, retryIn time.Duration, permanent bool) (dead bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			update background_jobs
			set state = case when $5 or attempts >= max_attempts then 'dead' else 'queued' end,
			    run_at = now() + $4::interval, leased_until = null, last_error = $3,
			    finished_at = case when $5 or attempts >= max_attempts then now() end
			where id = $1 and leased_by = $2 and state = 'running'
			returning state = 'dead'`, id, holder, clip(reason, 500), retryIn.String(), permanent).Scan(&dead)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrJobLeaseLost
		}
		return err
	})
	return dead, err
}

// GetJob reads one job in the tenant's scope.
func (db *DB) GetJob(ctx context.Context, tenantID, id uuid.UUID) (Job, error) {
	var j Job
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, kind, priority, payload, state, attempts, max_attempts, run_at,
			       leased_by, last_error, created_at
			from background_jobs where id = $1`, id).Scan(&j.ID, &j.TenantID, &j.Kind, &j.Priority, &j.Payload,
			&j.State, &j.Attempts, &j.MaxAttempts, &j.RunAt, &j.LeasedBy, &j.LastError, &j.CreatedAt)
	})
	return j, err
}

// QueueStat is the depth of one (kind, state) of a queue and the age of its
// oldest entry.
type QueueStat struct {
	Queue         string  `json:"queue"`
	Kind          string  `json:"kind"`
	State         string  `json:"state"`
	Count         int64   `json:"count"`
	OldestSeconds float64 `json:"oldest_seconds"`
}

// JobQueueStats counts background jobs by kind and state across every
// tenant. Succeeded jobs are not counted: they are history, not depth.
func (db *DB) JobQueueStats(ctx context.Context) ([]QueueStat, error) {
	var out []QueueStat
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select kind, state, count(*),
			       coalesce(extract(epoch from now() - min(case when state = 'queued' then run_at else created_at end)), 0)
			from background_jobs where state <> 'succeeded'
			group by kind, state order by kind, state`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			q := QueueStat{Queue: "jobs"}
			if err := rows.Scan(&q.Kind, &q.State, &q.Count, &q.OldestSeconds); err != nil {
				return err
			}
			q.OldestSeconds = max(0, q.OldestSeconds)
			out = append(out, q)
		}
		return rows.Err()
	})
	return out, err
}

// JobQueueStatsFor is JobQueueStats for one tenant, for its support bundle.
func (db *DB) JobQueueStatsFor(ctx context.Context, tenantID uuid.UUID) ([]QueueStat, error) {
	var out []QueueStat
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select 'jobs', kind, state, count(*), coalesce(extract(epoch from now() - min(created_at)), 0)
			from background_jobs where state <> 'succeeded' group by kind, state
			union all
			select 'patch', '', state, count(*), 0
			from patch_targets
			where state in ('pending','assigned','downloading','downloaded','staged','deferred','installing')
			group by state
			order by 1, 2, 3`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var q QueueStat
			if err := rows.Scan(&q.Queue, &q.Kind, &q.State, &q.Count, &q.OldestSeconds); err != nil {
				return err
			}
			out = append(out, q)
		}
		return rows.Err()
	})
	return out, err
}

// PatchQueueStats counts patch targets still in flight by state, across
// every tenant, with the age of the oldest by its last update. The patch
// store keeps updated_at as RFC 3339 text, so the age is computed from the
// lexically smallest value, which for UTC timestamps is the oldest.
func (db *DB) PatchQueueStats(ctx context.Context, now time.Time) ([]QueueStat, error) {
	var out []QueueStat
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.state, count(*), min(t.updated_at)
			from patch_targets t
			join patch_deployments d on d.tenant_id = t.tenant_id and d.deployment_id = t.deployment_id
			where d.state in ('active', 'paused')
			  and t.state in ('pending','assigned','downloading','downloaded','staged','deferred','installing')
			group by t.state order by t.state`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			q := QueueStat{Queue: "patch"}
			var oldest string
			if err := rows.Scan(&q.State, &q.Count, &oldest); err != nil {
				return err
			}
			if t, err := time.Parse(time.RFC3339Nano, oldest); err == nil {
				q.OldestSeconds = max(0, now.Sub(t).Seconds())
			}
			out = append(out, q)
		}
		return rows.Err()
	})
	return out, err
}

// PurgeFinishedJobs deletes succeeded jobs older than keep, and dead ones
// older than four times keep (a dead letter is evidence and stays longer).
func (db *DB) PurgeFinishedJobs(ctx context.Context, keep time.Duration) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			delete from background_jobs
			where (state = 'succeeded' and finished_at < now() - $1::interval)
			   or (state = 'dead' and finished_at < now() - ($1::interval * 4))`, keep.String())
		n = tag.RowsAffected()
		return err
	})
	return n, err
}
