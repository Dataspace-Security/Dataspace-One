package infrapatch

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Cluster roles.
const (
	RolePrimary = "primary"
	RoleReplica = "replica"
	RoleNode    = "node"
)

// Member is one server in a cluster.
type Member struct {
	DeviceID uuid.UUID `json:"device_id"`
	Role     string    `json:"role"`
	// Order among members of the same role (lower first).
	Order int `json:"order"`
	// Node is the Proxmox node name of this server, when it is one; the VM
	// migration step uses it. MigrateTo is the node its VMs move to.
	Node      string `json:"node,omitempty"`
	MigrateTo string `json:"migrate_to,omitempty"`
	// Hostname is filled when read back.
	Hostname string `json:"hostname,omitempty"`
}

// Cluster is servers patched in a declared order. The role is declared,
// not discovered: the agent never logs in to a database. A change's
// pre-check script confirms it on the server before anything is touched.
type Cluster struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Product   string    `json:"product"`
	Category  string    `json:"category"`
	Members   []Member  `json:"members"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// MaxMembers bounds a cluster.
const MaxMembers = 64

// validate checks a cluster's shape.
func (c *Cluster) validate() error {
	c.Name = clean(c.Name, 120)
	if c.Name == "" {
		return errf(ErrInvalid, "name is required")
	}
	p, ok := ProductByKey(c.Product)
	if !ok {
		return errf(ErrInvalid, "unknown product %q", c.Product)
	}
	switch p.Category {
	case CatDatabase, CatWeb, CatHypervisor:
		c.Category = p.Category
	default:
		return errf(ErrInvalid, "clusters are for databases, web servers and middleware, and hypervisor hosts")
	}
	if len(c.Members) == 0 || len(c.Members) > MaxMembers {
		return errf(ErrInvalid, "between 1 and %d members", MaxMembers)
	}
	seen := map[uuid.UUID]bool{}
	primaries := 0
	for i := range c.Members {
		m := &c.Members[i]
		if m.DeviceID == uuid.Nil || seen[m.DeviceID] {
			return errf(ErrInvalid, "each member is a different device")
		}
		seen[m.DeviceID] = true
		switch m.Role {
		case RolePrimary:
			primaries++
		case RoleReplica, RoleNode:
		default:
			return errf(ErrInvalid, "role is primary, replica or node")
		}
		if m.Node != "" && !pveNodeRe.MatchString(m.Node) || m.MigrateTo != "" && !pveNodeRe.MatchString(m.MigrateTo) {
			return errf(ErrInvalid, "node names are Proxmox node names")
		}
		m.Hostname = ""
	}
	if primaries > 1 {
		return errf(ErrInvalid, "a cluster has at most one primary")
	}
	if c.Category == CatHypervisor && primaries > 0 {
		return errf(ErrInvalid, "hypervisor clusters have nodes, not a primary")
	}
	return nil
}

// Sequence is the order members are patched in: replicas and nodes by
// their order, the primary last.
func (c Cluster) Sequence() []Member {
	out := append([]Member(nil), c.Members...)
	rank := func(m Member) int {
		if m.Role == RolePrimary {
			return 1
		}
		return 0
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank(out[i]) != rank(out[j]) {
			return rank(out[i]) < rank(out[j])
		}
		return out[i].Order < out[j].Order
	})
	return out
}

const clusterCols = `id, name, product, category, members, created_by, created_at, updated_at`

func scanCluster(r pgx.Row) (Cluster, error) {
	var c Cluster
	var raw []byte
	if err := r.Scan(&c.ID, &c.Name, &c.Product, &c.Category, &raw, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return c, err
	}
	_ = json.Unmarshal(raw, &c.Members)
	return c, nil
}

// fillHostnames names members from the devices table.
func fillHostnames(ctx context.Context, tx pgx.Tx, c *Cluster) error {
	for i := range c.Members {
		err := tx.QueryRow(ctx, `select hostname from devices where id = $1`, c.Members[i].DeviceID).Scan(&c.Members[i].Hostname)
		if noRows(err) {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// checkDevices: every member is a device of this tenant.
func checkDevices(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) error {
	var n int
	if err := tx.QueryRow(ctx, `select count(*) from devices where id = any($1)`, ids).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return errf(ErrInvalid, "every member must be an enrolled device")
	}
	return nil
}

// ListClusters returns the tenant's clusters.
func (s *Service) ListClusters(ctx context.Context, tenantID uuid.UUID) ([]Cluster, error) {
	out := []Cluster{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+clusterCols+` from infra_clusters order by name`)
		if err != nil {
			return err
		}
		for rows.Next() {
			c, err := scanCluster(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out = append(out, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out {
			if err := fillHostnames(ctx, tx, &out[i]); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

func getClusterTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Cluster, error) {
	c, err := scanCluster(tx.QueryRow(ctx, `select `+clusterCols+` from infra_clusters where id = $1`, id))
	if noRows(err) {
		return c, errf(ErrNotFound, "cluster")
	}
	if err != nil {
		return c, err
	}
	return c, fillHostnames(ctx, tx, &c)
}

// SaveCluster creates (zero ID) or replaces a cluster.
func (s *Service) SaveCluster(ctx context.Context, tenantID uuid.UUID, a Actor, c Cluster) (Cluster, error) {
	if err := c.validate(); err != nil {
		return Cluster{}, err
	}
	members, _ := json.Marshal(c.Members)
	var out Cluster
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		ids := make([]uuid.UUID, 0, len(c.Members))
		for _, m := range c.Members {
			ids = append(ids, m.DeviceID)
		}
		if err := checkDevices(ctx, tx, ids); err != nil {
			return err
		}
		action := "infra.cluster_updated"
		if c.ID == uuid.Nil {
			c.ID = store.NewID()
			action = "infra.cluster_created"
			if _, err := tx.Exec(ctx, `insert into infra_clusters (id, tenant_id, name, product, category, members, created_by)
				values ($1,$2,$3,$4,$5,$6,$7)`, c.ID, tenantID, c.Name, c.Product, c.Category, members, a.Email); err != nil {
				if isUnique(err) {
					return errf(ErrConflict, "a cluster named %q already exists", c.Name)
				}
				return err
			}
		} else {
			var busy bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from infra_changes where cluster_id = $1
				and status in ('approved', 'running', 'waiting'))`, c.ID).Scan(&busy); err != nil {
				return err
			}
			if busy {
				return errf(ErrConflict, "a change is running on this cluster; edit it when the change is done")
			}
			tag, err := tx.Exec(ctx, `update infra_clusters set name = $2, product = $3, category = $4, members = $5,
				updated_at = now() where id = $1`, c.ID, c.Name, c.Product, c.Category, members)
			if err != nil {
				if isUnique(err) {
					return errf(ErrConflict, "a cluster named %q already exists", c.Name)
				}
				return err
			}
			if tag.RowsAffected() == 0 {
				return errf(ErrNotFound, "cluster")
			}
		}
		if err := s.audit(ctx, tx, tenantID, a, action, "infra_cluster", c.ID.String(),
			map[string]any{"name": c.Name, "product": c.Product, "members": len(c.Members)}); err != nil {
			return err
		}
		var err error
		out, err = getClusterTx(ctx, tx, c.ID)
		return err
	})
	return out, err
}
