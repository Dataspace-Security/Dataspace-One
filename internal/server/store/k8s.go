package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Kubernetes (0611): cluster connections, inventory, running images and
// maintenance runs.

// K8sCluster is one cluster connection. The token is not on it.
type K8sCluster struct {
	ID           uuid.UUID       `json:"id"`
	Name         string          `json:"name"`
	APIURL       string          `json:"api_url"`
	CAPEM        string          `json:"ca_pem,omitempty"`
	WriteEnabled bool            `json:"write_enabled"`
	Inventory    json.RawMessage `json:"inventory,omitempty"`
	LastReadAt   *time.Time      `json:"last_read_at,omitempty"`
	LastError    string          `json:"last_error,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

// PutK8sCluster inserts or replaces a cluster; a nil token keeps the stored one.
func (db *DB) PutK8sCluster(ctx context.Context, tenantID uuid.UUID, c K8sCluster, sealedToken []byte, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if sealedToken == nil {
			tag, err := tx.Exec(ctx, `update k8s_clusters set name = $2, api_url = $3, ca_pem = $4, write_enabled = $5 where id = $1`,
				c.ID, c.Name, c.APIURL, c.CAPEM, c.WriteEnabled)
			if err == nil && tag.RowsAffected() == 0 {
				return ErrContainerNotFound
			}
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into k8s_clusters (tenant_id, id, name, api_url, ca_pem, token_sealed, write_enabled, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			on conflict (tenant_id, id) do update set name = excluded.name, api_url = excluded.api_url,
				ca_pem = excluded.ca_pem, token_sealed = excluded.token_sealed, write_enabled = excluded.write_enabled`,
			tenantID, c.ID, c.Name, c.APIURL, c.CAPEM, sealedToken, c.WriteEnabled, by)
		return err
	})
}

const k8sClusterCols = `id, name, api_url, ca_pem, write_enabled, inventory, last_read_at, last_error, created_at`

func scanK8sCluster(row pgx.Row, c *K8sCluster) error {
	return row.Scan(&c.ID, &c.Name, &c.APIURL, &c.CAPEM, &c.WriteEnabled, &c.Inventory, &c.LastReadAt, &c.LastError, &c.CreatedAt)
}

// ListK8sClusters lists the clusters with their last inventory.
func (db *DB) ListK8sClusters(ctx context.Context, tenantID uuid.UUID) ([]K8sCluster, error) {
	out := []K8sCluster{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+k8sClusterCols+` from k8s_clusters order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c K8sCluster
			if err := scanK8sCluster(rows, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// K8sClusterWithToken reads one cluster and its sealed token.
func (db *DB) K8sClusterWithToken(ctx context.Context, tenantID, id uuid.UUID) (K8sCluster, []byte, error) {
	var c K8sCluster
	var tok []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select `+k8sClusterCols+`, token_sealed from k8s_clusters where id = $1`, id).
			Scan(&c.ID, &c.Name, &c.APIURL, &c.CAPEM, &c.WriteEnabled, &c.Inventory, &c.LastReadAt, &c.LastError, &c.CreatedAt, &tok)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return c, tok, err
}

// DeleteK8sCluster removes a cluster, its running images and its runs.
func (db *DB) DeleteK8sCluster(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from k8s_clusters where id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrContainerNotFound
		}
		return err
	})
}

// RunningImageRow is one running image for SaveK8sInventory.
type RunningImageRow struct {
	Ref, Digest, Namespace, Image string
	Pods                          int
}

// SaveK8sInventory stores a read and replaces the cluster's running images.
func (db *DB) SaveK8sInventory(ctx context.Context, tenantID, id uuid.UUID, inv json.RawMessage, running []RunningImageRow, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `update k8s_clusters set inventory = $2, last_read_at = $3, last_error = '' where id = $1`, id, inv, at); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from k8s_running_images where cluster_id = $1`, id); err != nil {
			return err
		}
		for _, r := range running {
			if _, err := tx.Exec(ctx, `
				insert into k8s_running_images (tenant_id, cluster_id, ref, digest, namespace, image, pods, seen_at)
				values ($1, $2, $3, $4, $5, $6, $7, $8)
				on conflict (tenant_id, cluster_id, image, digest, namespace) do update set pods = k8s_running_images.pods + excluded.pods`,
				tenantID, id, r.Ref, r.Digest, r.Namespace, r.Image, r.Pods, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// NoteK8sReadError records a failed read; the last inventory stays.
func (db *DB) NoteK8sReadError(ctx context.Context, tenantID, id uuid.UUID, msg string) error {
	if len(msg) > 500 {
		msg = msg[:500]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update k8s_clusters set last_error = $2 where id = $1`, id, msg)
		return err
	})
}

// RunningDigest is one image digest running somewhere in the workspace.
type RunningDigest struct{ Ref, Digest string }

// RunningContainerDigests lists the distinct (ref, digest) pairs running in
// any connected cluster.
func (db *DB) RunningContainerDigests(ctx context.Context, tenantID uuid.UUID) ([]RunningDigest, error) {
	var out []RunningDigest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct ref, digest from k8s_running_images where digest <> '' order by 1, 2`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RunningDigest
			if err := rows.Scan(&r.Ref, &r.Digest); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// IsContainerDigestRunning reports whether a digest of ref runs anywhere.
func (db *DB) IsContainerDigestRunning(ctx context.Context, tenantID uuid.UUID, ref, digest string) (bool, error) {
	var ok bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select exists (select 1 from k8s_running_images where ref = $1 and digest = $2)`, ref, digest).Scan(&ok)
	})
	return ok, err
}

// NodeDevice is a device a node may be linked to.
type NodeDevice struct {
	ID        uuid.UUID
	MachineID string
	Hostname  string
}

// DevicesForNodeLink lists the workspace's devices (id, machine id, host
// name) for linking cluster nodes to the agents running on them.
func (db *DB) DevicesForNodeLink(ctx context.Context, tenantID uuid.UUID) ([]NodeDevice, error) {
	var out []NodeDevice
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id, machine_id, hostname from devices`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d NodeDevice
			if err := rows.Scan(&d.ID, &d.MachineID, &d.Hostname); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// DevicePatched answers the maintenance patch step: the device has no patch
// target still in progress, no restart pending, and has checked in after
// since. detail says what is outstanding.
func (db *DB) DevicePatched(ctx context.Context, tenantID, deviceID uuid.UUID, since time.Time) (bool, string, error) {
	var outstanding, reboot int
	var lastSeen string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select count(*) from patch_targets
			where endpoint_id = $1 and state in ('pending', 'assigned', 'downloading', 'staged', 'downloaded', 'installing', 'deferred', 'pending_reboot')`,
			deviceID.String()).Scan(&outstanding); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `select reboot_pending, last_seen from patch_endpoints where endpoint_id = $1 and retired_at = ''`,
			deviceID.String()).Scan(&reboot, &lastSeen)
		if errors.Is(err, pgx.ErrNoRows) {
			lastSeen = ""
			return nil
		}
		return err
	})
	if err != nil {
		return false, "", err
	}
	seen, _ := time.Parse(time.RFC3339Nano, lastSeen)
	switch {
	case lastSeen == "":
		return false, "the device is not enrolled for patching", nil
	case outstanding > 0:
		return false, strconv.Itoa(outstanding) + " patch installs still in progress on the device", nil
	case reboot > 0:
		return false, "the device is waiting to restart", nil
	case !seen.After(since):
		return false, "waiting for the device to check in after the drain", nil
	}
	return true, "", nil
}

// MaintenanceRunRow is one stored maintenance run.
type MaintenanceRunRow struct {
	ID             uuid.UUID       `json:"id"`
	ClusterID      uuid.UUID       `json:"cluster_id"`
	State          string          `json:"state"`
	Run            json.RawMessage `json:"run"`
	RequestedBy    uuid.UUID       `json:"requested_by"`
	RequestedEmail string          `json:"requested_email"`
	ApprovedBy     *uuid.UUID      `json:"approved_by,omitempty"`
	ApprovedEmail  string          `json:"approved_email,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// ErrMaintenanceActive is a second active run on a cluster.
var ErrMaintenanceActive = errors.New("store: the cluster already has a maintenance run in progress")

// CreateMaintenanceRun stores a new run awaiting approval.
func (db *DB) CreateMaintenanceRun(ctx context.Context, tenantID uuid.UUID, r MaintenanceRunRow) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into k8s_maintenance_runs (tenant_id, id, cluster_id, state, run, requested_by, requested_email)
			values ($1, $2, $3, $4, $5, $6, $7)`, tenantID, r.ID, r.ClusterID, r.State, r.Run, r.RequestedBy, r.RequestedEmail)
		return err
	})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" && strings.Contains(pe.ConstraintName, "active") {
		return ErrMaintenanceActive
	}
	return err
}

const runCols = `id, cluster_id, state, run, requested_by, requested_email, approved_by, approved_email, created_at, updated_at`

func scanRun(row pgx.Row, r *MaintenanceRunRow) error {
	return row.Scan(&r.ID, &r.ClusterID, &r.State, &r.Run, &r.RequestedBy, &r.RequestedEmail, &r.ApprovedBy, &r.ApprovedEmail, &r.CreatedAt, &r.UpdatedAt)
}

// MaintenanceRun reads one run, locking it when forUpdate is set inside fn.
func (db *DB) MaintenanceRun(ctx context.Context, tenantID, id uuid.UUID) (MaintenanceRunRow, error) {
	var r MaintenanceRunRow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := scanRun(tx.QueryRow(ctx, `select `+runCols+` from k8s_maintenance_runs where id = $1`, id), &r)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return r, err
}

// ListMaintenanceRuns lists a cluster's runs, newest first.
func (db *DB) ListMaintenanceRuns(ctx context.Context, tenantID, clusterID uuid.UUID) ([]MaintenanceRunRow, error) {
	out := []MaintenanceRunRow{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+runCols+` from k8s_maintenance_runs where cluster_id = $1 order by created_at desc limit 50`, clusterID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r MaintenanceRunRow
			if err := scanRun(rows, &r); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// UpdateMaintenanceRun changes a run under a row lock: fn sees the stored
// row and returns the new state and document (or an error to change
// nothing). Serialises the console's approve/pause/resume with the sweep.
func (db *DB) UpdateMaintenanceRun(ctx context.Context, tenantID, id uuid.UUID, fn func(*MaintenanceRunRow) error) (MaintenanceRunRow, error) {
	var r MaintenanceRunRow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := scanRun(tx.QueryRow(ctx, `select `+runCols+` from k8s_maintenance_runs where id = $1 for update`, id), &r)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		if err != nil {
			return err
		}
		if err := fn(&r); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			update k8s_maintenance_runs set state = $2, run = $3, approved_by = $4, approved_email = $5, updated_at = now()
			where id = $1 returning updated_at`, id, r.State, r.Run, r.ApprovedBy, r.ApprovedEmail).Scan(&r.UpdatedAt)
	})
	return r, err
}

// RunningMaintenance is a run the sweep advances.
type RunningMaintenance struct{ TenantID, ID uuid.UUID }

// RunningMaintenanceRuns lists every running run across workspaces, for
// the sweep (system pool: it has no tenant of its own).
func (db *DB) RunningMaintenanceRuns(ctx context.Context) ([]RunningMaintenance, error) {
	var out []RunningMaintenance
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select tenant_id, id from k8s_maintenance_runs where state = 'running' order by updated_at limit 200`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RunningMaintenance
			if err := rows.Scan(&r.TenantID, &r.ID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
