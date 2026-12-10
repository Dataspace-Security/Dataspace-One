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

// Servers (0572): clusters, dependencies and rolling patch runs. The
// orchestration lives in internal/server/servers; this is its storage.

var (
	ErrClusterNotFound    = errors.New("store: no such cluster")
	ErrClusterExists      = errors.New("store: a cluster with that name already exists")
	ErrRollingRunNotFound = errors.New("store: no such rolling run")
	ErrDependencyExists   = errors.New("store: that dependency is already declared")
	ErrNotServer          = errors.New("store: a cluster member must be a device tagged server")
)

// ServerInfo is one device tagged server.
type ServerInfo struct {
	DeviceID    uuid.UUID  `json:"device_id"`
	Hostname    string     `json:"hostname"`
	OS          string     `json:"os"`
	OSVersion   string     `json:"os_version"`
	Criticality string     `json:"criticality,omitempty"`
	LastSeen    *time.Time `json:"last_seen,omitempty"`
	Clusters    []string   `json:"clusters"`
	Listening   []int      `json:"listening"`
}

// ListServers lists the tenant's devices tagged server.
func (db *DB) ListServers(ctx context.Context, tenantID uuid.UUID) ([]ServerInfo, error) {
	out := []ServerInfo{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.id, d.hostname, d.os, coalesce(d.os_version, ''), coalesce(e.criticality, ''), d.last_seen_at,
			       coalesce((select array_agg(c.name order by c.name) from server_cluster_members m
			                   join server_clusters c on c.tenant_id = m.tenant_id and c.id = m.cluster_id
			                 where m.tenant_id = d.tenant_id and m.device_id = d.id), '{}'),
			       coalesce((select array_agg(distinct l.port order by l.port) from device_listeners l
			                 where l.tenant_id = d.tenant_id and l.device_id = d.id), '{}')
			from devices d
			  join device_remote_tags t on t.tenant_id = d.tenant_id and t.device_id = d.id and t.tag = 'server'
			  left join patch_endpoints e on e.tenant_id = d.tenant_id and e.endpoint_id = d.id::text
			where d.retired_at is null order by d.hostname`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s ServerInfo
			var ports []int32
			if err := rows.Scan(&s.DeviceID, &s.Hostname, &s.OS, &s.OSVersion, &s.Criticality, &s.LastSeen, &s.Clusters, &ports); err != nil {
				return err
			}
			for _, p := range ports {
				s.Listening = append(s.Listening, int(p))
			}
			if s.Listening == nil {
				s.Listening = []int{}
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

// ClusterMember is one server in a cluster.
type ClusterMember struct {
	DeviceID uuid.UUID  `json:"device_id"`
	Hostname string     `json:"hostname"`
	Position int        `json:"position"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
}

// ServerCluster is a cluster and its members.
type ServerCluster struct {
	ID                 uuid.UUID       `json:"id"`
	Name               string          `json:"name"`
	MinHealthy         int             `json:"min_healthy"`
	HealthChecks       json.RawMessage `json:"health_checks"`
	PreHookScriptID    *uuid.UUID      `json:"pre_hook_script_id,omitempty"`
	PostHookScriptID   *uuid.UUID      `json:"post_hook_script_id,omitempty"`
	HookTimeoutMinutes int             `json:"hook_timeout_minutes"`
	CreatedBy          string          `json:"created_by,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	Members            []ClusterMember `json:"members"`
}

// SaveCluster creates (zero ID) or replaces a cluster with its members, in
// the order given. Every member must be tagged server.
func (db *DB) SaveCluster(ctx context.Context, tenantID uuid.UUID, c ServerCluster, members []uuid.UUID) (ServerCluster, error) {
	if c.HookTimeoutMinutes == 0 {
		c.HookTimeoutMinutes = 30
	}
	if len(c.HealthChecks) == 0 {
		c.HealthChecks = json.RawMessage("[]")
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if c.ID == uuid.Nil {
			c.ID = NewID()
			if _, err := tx.Exec(ctx, `insert into server_clusters (id, tenant_id, name, min_healthy, health_checks,
				pre_hook_script_id, post_hook_script_id, hook_timeout_minutes, created_by)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, c.ID, tenantID, c.Name, c.MinHealthy, c.HealthChecks,
				c.PreHookScriptID, c.PostHookScriptID, c.HookTimeoutMinutes, c.CreatedBy); err != nil {
				return err
			}
		} else {
			tag, err := tx.Exec(ctx, `update server_clusters set name = $2, min_healthy = $3, health_checks = $4,
				pre_hook_script_id = $5, post_hook_script_id = $6, hook_timeout_minutes = $7 where id = $1`,
				c.ID, c.Name, c.MinHealthy, c.HealthChecks, c.PreHookScriptID, c.PostHookScriptID, c.HookTimeoutMinutes)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrClusterNotFound
			}
			if _, err := tx.Exec(ctx, `delete from server_cluster_members where cluster_id = $1`, c.ID); err != nil {
				return err
			}
		}
		for i, d := range members {
			var server bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from device_remote_tags where device_id = $1 and tag = 'server')`, d).Scan(&server); err != nil {
				return err
			}
			if !server {
				return ErrNotServer
			}
			if _, err := tx.Exec(ctx, `insert into server_cluster_members (tenant_id, cluster_id, device_id, position)
				values ($1, $2, $3, $4)`, tenantID, c.ID, d, i); err != nil {
				return err
			}
		}
		return nil
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ServerCluster{}, ErrClusterExists
	}
	if err != nil {
		return ServerCluster{}, err
	}
	return db.GetCluster(ctx, tenantID, c.ID)
}

// DeleteCluster removes a cluster (and, by cascade, its runs).
func (db *DB) DeleteCluster(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from server_clusters where id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrClusterNotFound
		}
		return err
	})
}

const clusterCols = `c.id, c.name, c.min_healthy, c.health_checks, c.pre_hook_script_id, c.post_hook_script_id,
	c.hook_timeout_minutes, c.created_by, c.created_at,
	coalesce((select jsonb_agg(jsonb_build_object('device_id', m.device_id, 'hostname', d.hostname,
	    'position', m.position, 'last_seen', d.last_seen_at) order by m.position)
	  from server_cluster_members m join devices d on d.tenant_id = m.tenant_id and d.id = m.device_id
	  where m.tenant_id = c.tenant_id and m.cluster_id = c.id), '[]')`

func scanCluster(row pgx.Row) (ServerCluster, error) {
	var c ServerCluster
	var members []byte
	err := row.Scan(&c.ID, &c.Name, &c.MinHealthy, &c.HealthChecks, &c.PreHookScriptID, &c.PostHookScriptID,
		&c.HookTimeoutMinutes, &c.CreatedBy, &c.CreatedAt, &members)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(members, &c.Members)
	return c, err
}

// GetCluster reads one cluster.
func (db *DB) GetCluster(ctx context.Context, tenantID, id uuid.UUID) (ServerCluster, error) {
	var c ServerCluster
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = scanCluster(tx.QueryRow(ctx, `select `+clusterCols+` from server_clusters c where c.id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrClusterNotFound
		}
		return err
	})
	return c, err
}

// ListClusters lists the tenant's clusters.
func (db *DB) ListClusters(ctx context.Context, tenantID uuid.UUID) ([]ServerCluster, error) {
	out := []ServerCluster{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+clusterCols+` from server_clusters c order by c.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCluster(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Dependency is an edge: From needs To.
type Dependency struct {
	ID       *uuid.UUID `json:"id,omitempty"`
	From     uuid.UUID  `json:"from_device"`
	FromHost string     `json:"from_hostname"`
	To       uuid.UUID  `json:"to_device"`
	ToHost   string     `json:"to_hostname"`
	Port     *int       `json:"port,omitempty"`
	Service  string     `json:"service,omitempty"`
	// Source is declared (a person said so) or observed (From was seen
	// connected to a port To listens on).
	Source string `json:"source"`
}

// AddDependency declares that from needs to.
func (db *DB) AddDependency(ctx context.Context, tenantID uuid.UUID, d Dependency, by string) (Dependency, error) {
	id := NewID()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into server_dependencies (id, tenant_id, from_device, to_device, port, service, created_by)
			values ($1, $2, $3, $4, $5, $6, $7)`, id, tenantID, d.From, d.To, d.Port, d.Service, by)
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return Dependency{}, ErrDependencyExists
		case "23503":
			return Dependency{}, ErrDeviceNotFound
		}
	}
	if err != nil {
		return Dependency{}, fmt.Errorf("store: add dependency: %w", err)
	}
	d.ID, d.Source = &id, "declared"
	return d, nil
}

// DeleteDependency removes a declared dependency.
func (db *DB) DeleteDependency(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from server_dependencies where id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return err
	})
}

// ListDependencies returns the declared dependencies and those observed:
// a server connected to an address another device reports in its hardware
// and a port that device listens on.
func (db *DB) ListDependencies(ctx context.Context, tenantID uuid.UUID) ([]Dependency, error) {
	out := []Dependency{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.id, s.from_device, f.hostname, s.to_device, t.hostname, s.port, s.service, 'declared'
			from server_dependencies s
			  join devices f on f.tenant_id = s.tenant_id and f.id = s.from_device
			  join devices t on t.tenant_id = s.tenant_id and t.id = s.to_device
			union all
			select distinct null::uuid, c.device_id, f.hostname, l.device_id, t.hostname, l.port, '', 'observed'
			from device_connections c
			  join devices f on f.tenant_id = c.tenant_id and f.id = c.device_id
			  join patch_endpoints e on e.tenant_id = c.tenant_id
			       and e.hardware -> 'ip_addresses' ? c.remote_ip
			  join devices t on t.tenant_id = e.tenant_id and t.id::text = e.endpoint_id and t.id <> c.device_id
			  join device_listeners l on l.tenant_id = t.tenant_id and l.device_id = t.id and l.port = c.remote_port
			where t.retired_at is null and f.retired_at is null
			order by 3, 5`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Dependency
			var port *int32
			if err := rows.Scan(&d.ID, &d.From, &d.FromHost, &d.To, &d.ToHost, &port, &d.Service, &d.Source); err != nil {
				return err
			}
			if port != nil {
				p := int(*port)
				d.Port = &p
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// Rolling runs.

// Rolling run and step states.
const (
	RunPendingApproval = "pending_approval"
	RunRunning         = "running"
	RunWaitingHealthy  = "waiting_healthy"
	RunPaused          = "paused"
	RunCompleted       = "completed"
	RunCancelled       = "cancelled"

	StepPending    = "pending"
	StepDraining   = "draining"
	StepPatching   = "patching"
	StepUndraining = "undraining"
	StepDone       = "done"
	StepFailed     = "failed"
)

// RollingStep is one member's progress.
type RollingStep struct {
	Position   int        `json:"position"`
	DeviceID   uuid.UUID  `json:"device_id"`
	Hostname   string     `json:"hostname"`
	State      string     `json:"state"`
	PreRunID   *uuid.UUID `json:"pre_run_id,omitempty"`
	PostRunID  *uuid.UUID `json:"post_run_id,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Detail     string     `json:"detail,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
}

// RollingRun is a run and its steps.
type RollingRun struct {
	ID           uuid.UUID     `json:"id"`
	TenantID     uuid.UUID     `json:"-"`
	ClusterID    uuid.UUID     `json:"cluster_id"`
	ClusterName  string        `json:"cluster_name"`
	PackageID    string        `json:"package_id"`
	DeploymentID string        `json:"deployment_id"`
	State        string        `json:"state"`
	CurrentIndex int           `json:"current_index"`
	Reason       string        `json:"reason"`
	Detail       string        `json:"detail,omitempty"`
	CreatedBy    string        `json:"created_by,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	Steps        []RollingStep `json:"steps"`
}

// CreateRollingRun stores a run and its steps (members in patch order).
func (db *DB) CreateRollingRun(ctx context.Context, tenantID uuid.UUID, run RollingRun) (RollingRun, error) {
	if run.ID == uuid.Nil {
		run.ID = NewID()
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `insert into rolling_runs (id, tenant_id, cluster_id, package_id, deployment_id, reason, created_by)
			values ($1, $2, $3, $4, $5, $6, $7)`, run.ID, tenantID, run.ClusterID, run.PackageID, run.DeploymentID,
			run.Reason, run.CreatedBy); err != nil {
			return err
		}
		for i, s := range run.Steps {
			if _, err := tx.Exec(ctx, `insert into rolling_run_steps (tenant_id, run_id, position, device_id)
				values ($1, $2, $3, $4)`, tenantID, run.ID, i, s.DeviceID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return RollingRun{}, fmt.Errorf("store: create rolling run: %w", err)
	}
	return db.GetRollingRun(ctx, tenantID, run.ID)
}

// GetRollingRun reads a run with its steps.
func (db *DB) GetRollingRun(ctx context.Context, tenantID, id uuid.UUID) (RollingRun, error) {
	var r RollingRun
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select r.id, r.tenant_id, r.cluster_id, coalesce(c.name, ''), r.package_id, r.deployment_id,
			r.state, r.current_index, r.reason, r.detail, r.created_by, r.created_at, r.updated_at
			from rolling_runs r left join server_clusters c on c.tenant_id = r.tenant_id and c.id = r.cluster_id
			where r.id = $1`, id).Scan(&r.ID, &r.TenantID, &r.ClusterID, &r.ClusterName, &r.PackageID, &r.DeploymentID,
			&r.State, &r.CurrentIndex, &r.Reason, &r.Detail, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRollingRunNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select s.position, s.device_id, d.hostname, s.state, s.pre_run_id, s.post_run_id,
			s.started_at, s.finished_at, s.detail, d.last_seen_at
			from rolling_run_steps s join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
			where s.run_id = $1 order by s.position`, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s RollingStep
			if err := rows.Scan(&s.Position, &s.DeviceID, &s.Hostname, &s.State, &s.PreRunID, &s.PostRunID,
				&s.StartedAt, &s.FinishedAt, &s.Detail, &s.LastSeen); err != nil {
				return err
			}
			r.Steps = append(r.Steps, s)
		}
		return rows.Err()
	})
	return r, err
}

// ListRollingRuns lists the tenant's runs, newest first, without steps.
func (db *DB) ListRollingRuns(ctx context.Context, tenantID uuid.UUID, limit int) ([]RollingRun, error) {
	out := []RollingRun{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select r.id, r.cluster_id, coalesce(c.name, ''), r.package_id, r.deployment_id,
			r.state, r.current_index, r.reason, r.detail, r.created_by, r.created_at, r.updated_at
			from rolling_runs r left join server_clusters c on c.tenant_id = r.tenant_id and c.id = r.cluster_id
			order by r.created_at desc limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RollingRun
			if err := rows.Scan(&r.ID, &r.ClusterID, &r.ClusterName, &r.PackageID, &r.DeploymentID, &r.State,
				&r.CurrentIndex, &r.Reason, &r.Detail, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// SetRollingRun records a run's state.
func (db *DB) SetRollingRun(ctx context.Context, tenantID, id uuid.UUID, state string, index int, detail string) error {
	if len(detail) > 2000 {
		detail = detail[:2000]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update rolling_runs set state = $2, current_index = $3, detail = $4, updated_at = now()
			where id = $1`, id, state, index, detail)
		return err
	})
}

// StepUpdate is what changes on a step; nil fields are left alone.
type StepUpdate struct {
	State     string
	PreRunID  *uuid.UUID
	PostRunID *uuid.UUID
	Started   bool
	Finished  bool
	Detail    string
}

// SetRollingStep records a step's state.
func (db *DB) SetRollingStep(ctx context.Context, tenantID, runID uuid.UUID, position int, u StepUpdate) error {
	if len(u.Detail) > 2000 {
		u.Detail = u.Detail[:2000]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update rolling_run_steps set state = $3,
			pre_run_id = coalesce($4, pre_run_id), post_run_id = coalesce($5, post_run_id),
			started_at = case when $6 then now() else started_at end,
			finished_at = case when $7 then now() else finished_at end,
			detail = $8
			where run_id = $1 and position = $2`, runID, position, u.State, u.PreRunID, u.PostRunID, u.Started, u.Finished, u.Detail)
		return err
	})
}

// RunRef names a run to work on.
type RunRef struct {
	TenantID uuid.UUID
	ID       uuid.UUID
}

// ClaimRollingRuns leases the runs that may move (every tenant), so two
// replicas never step the same run at once. A lease lapses after lease.
func (db *DB) ClaimRollingRuns(ctx context.Context, lease time.Duration) ([]RunRef, error) {
	var out []RunRef
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `update rolling_runs set lease_until = now() + $1::interval
			where state in ('pending_approval', 'running', 'waiting_healthy')
			  and (lease_until is null or lease_until < now())
			returning tenant_id, id`, fmt.Sprintf("%d seconds", int(lease.Seconds())))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RunRef
			if err := rows.Scan(&r.TenantID, &r.ID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ReleaseRollingRun ends a lease early.
func (db *DB) ReleaseRollingRun(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update rolling_runs set lease_until = null where id = $1`, id)
		return err
	})
}

// DependencyEdgesAmong returns declared and observed edges between the
// given devices, as (from needs to).
func (db *DB) DependencyEdgesAmong(ctx context.Context, tenantID uuid.UUID, devices []uuid.UUID) ([][2]uuid.UUID, error) {
	deps, err := db.ListDependencies(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	in := map[uuid.UUID]bool{}
	for _, d := range devices {
		in[d] = true
	}
	var out [][2]uuid.UUID
	for _, d := range deps {
		if in[d.From] && in[d.To] {
			out = append(out, [2]uuid.UUID{d.From, d.To})
		}
	}
	return out, nil
}
