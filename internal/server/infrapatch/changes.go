package infrapatch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Change statuses.
const (
	StatusPending   = "pending_approval"
	StatusApproved  = "approved"
	StatusRunning   = "running"
	StatusWaiting   = "waiting"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusHalted    = "halted"
	StatusRejected  = "rejected"
	StatusCancelled = "cancelled"
)

// Step kinds.
const (
	StepScript = "script"         // a library script on one device
	StepVerify = "verify_version" // the device's inventory reports the target version
	StepProbe  = "http_probe"     // an HTTP GET answers below 400
	StepNet    = "network"        // a network device's vendor API (backup, upgrade, diff)
	StepVLCM   = "vlcm"           // vCenter Lifecycle Manager (check, apply, compliance)
	StepPVE    = "proxmox"        // Proxmox VE (migrate running VMs off a node)
	StepManual = "manual"         // an operator does it and confirms
	StepGate   = "stage_gate"     // the first unit is done; an operator continues to the rest
)

// Step states.
const (
	StatePending  = "pending"
	StateRunning  = "running"
	StateOperator = "waiting_operator"
	StateOK       = "ok"
	StateFailed   = "failed"
)

// Step is one step of a change's plan.
type Step struct {
	Index int    `json:"index"`
	Kind  string `json:"kind"`
	// Op is what the step does within its kind: precheck, patch, postcheck,
	// failover, drain, resume (script); backup_before, upgrade,
	// backup_after, diff (network); check, apply, compliance (vlcm);
	// migrate (proxmox).
	Op    string `json:"op,omitempty"`
	Title string `json:"title"`
	// Stage 0 is the first unit, done alone; 1 is the rest.
	Stage    int        `json:"stage"`
	Host     string     `json:"host,omitempty"`
	DeviceID *uuid.UUID `json:"device_id,omitempty"`
	TargetID *uuid.UUID `json:"target_id,omitempty"`
	Script   *Pin       `json:"script,omitempty"`
	// Arg: the probe URL, the vCenter cluster id, the Proxmox node and its
	// migration target ("pve1>pve2").
	Arg          string   `json:"arg,omitempty"`
	Instructions []string `json:"instructions,omitempty"`

	State       string     `json:"state"`
	RunID       *uuid.UUID `json:"run_id,omitempty"`
	Job         string     `json:"job,omitempty"`
	BackupID    *uuid.UUID `json:"backup_id,omitempty"`
	Message     string     `json:"message,omitempty"`
	Diff        []string   `json:"diff,omitempty"`
	Attempts    int        `json:"attempts,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	ConfirmedBy string     `json:"confirmed_by,omitempty"`
}

// Pin is a library script pinned to the version a change was approved with.
type Pin struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Version int       `json:"version"`
	Digest  string    `json:"digest"`
}

// ChangeScripts names the library scripts a change's host steps run.
type ChangeScripts struct {
	Precheck  *uuid.UUID `json:"precheck,omitempty"`
	Patch     *uuid.UUID `json:"patch,omitempty"`
	Postcheck *uuid.UUID `json:"postcheck,omitempty"`
	Failover  *uuid.UUID `json:"failover,omitempty"`
	Drain     *uuid.UUID `json:"drain,omitempty"`
	Resume    *uuid.UUID `json:"resume,omitempty"`
}

// NewChange is a change request.
type NewChange struct {
	Category      string        `json:"category"`
	Title         string        `json:"title"`
	Product       string        `json:"product"`
	TargetVersion string        `json:"target_version"`
	ClusterID     *uuid.UUID    `json:"cluster_id,omitempty"`
	DeviceIDs     []uuid.UUID   `json:"device_ids,omitempty"`
	TargetIDs     []uuid.UUID   `json:"target_ids,omitempty"`
	WindowID      uuid.UUID     `json:"window_id"`
	Recovery      Recovery      `json:"recovery"`
	Scripts       ChangeScripts `json:"scripts"`
	ProbeURL      string        `json:"probe_url,omitempty"`
	// VCenterCluster is the vCenter cluster id (domain-c8) an ESXi change
	// remediates.
	VCenterCluster string `json:"vcenter_cluster,omitempty"`
	Reason         string `json:"reason"`
}

// Change is a stored change.
type Change struct {
	ID            uuid.UUID     `json:"id"`
	Category      string        `json:"category"`
	Title         string        `json:"title"`
	Product       string        `json:"product"`
	TargetVersion string        `json:"target_version"`
	ClusterID     *uuid.UUID    `json:"cluster_id,omitempty"`
	DeviceIDs     []uuid.UUID   `json:"device_ids"`
	TargetIDs     []uuid.UUID   `json:"target_ids"`
	WindowID      uuid.UUID     `json:"window_id"`
	Recovery      Recovery      `json:"recovery"`
	Scripts       ChangeScripts `json:"scripts"`
	ProbeURL      string        `json:"probe_url"`
	Plan          []Step        `json:"plan"`
	CurrentStep   int           `json:"current_step"`
	Status        string        `json:"status"`
	Reason        string        `json:"reason"`
	RequestedBy   string        `json:"requested_by"`
	RequestedByID uuid.UUID     `json:"requested_by_id"`
	ApprovedBy    string        `json:"approved_by"`
	ApprovedByID  *uuid.UUID    `json:"approved_by_id,omitempty"`
	ApprovedAt    *time.Time    `json:"approved_at,omitempty"`
	DecisionNote  string        `json:"decision_note"`
	Error         string        `json:"error"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
	FinishedAt    *time.Time    `json:"finished_at,omitempty"`

	// Progress, for the console.
	StepsDone  int    `json:"steps_done"`
	StepsTotal int    `json:"steps_total"`
	WindowName string `json:"window_name,omitempty"`
}

func (c *Change) progress() {
	c.StepsTotal, c.StepsDone = len(c.Plan), 0
	for _, s := range c.Plan {
		if s.State == StateOK {
			c.StepsDone++
		}
	}
}

// Active reports whether the change still has work.
func (c Change) Active() bool {
	return c.Status == StatusApproved || c.Status == StatusRunning || c.Status == StatusWaiting
}

const changeCols = `id, category, title, product, target_version, cluster_id, device_ids, target_ids, window_id,
	recovery, scripts, probe_url, plan, current_step, status, reason, requested_by, requested_by_id,
	approved_by, approved_by_id, approved_at, decision_note, error, created_at, updated_at, finished_at`

func scanChange(r pgx.Row) (Change, error) {
	var c Change
	var rec, scr, plan []byte
	err := r.Scan(&c.ID, &c.Category, &c.Title, &c.Product, &c.TargetVersion, &c.ClusterID, &c.DeviceIDs, &c.TargetIDs,
		&c.WindowID, &rec, &scr, &c.ProbeURL, &plan, &c.CurrentStep, &c.Status, &c.Reason, &c.RequestedBy,
		&c.RequestedByID, &c.ApprovedBy, &c.ApprovedByID, &c.ApprovedAt, &c.DecisionNote, &c.Error,
		&c.CreatedAt, &c.UpdatedAt, &c.FinishedAt)
	if err != nil {
		return c, err
	}
	_ = json.Unmarshal(rec, &c.Recovery)
	_ = json.Unmarshal(scr, &c.Scripts)
	_ = json.Unmarshal(plan, &c.Plan)
	if c.DeviceIDs == nil {
		c.DeviceIDs = []uuid.UUID{}
	}
	if c.TargetIDs == nil {
		c.TargetIDs = []uuid.UUID{}
	}
	c.progress()
	return c, nil
}

// loadWindow reads one maintenance window (patch_maintenance_windows).
func loadWindow(ctx context.Context, tx pgx.Tx, id uuid.UUID) (patch.MaintenanceWindow, error) {
	var m patch.MaintenanceWindow
	var days []byte
	err := tx.QueryRow(ctx, `select id, name, days, window_start, window_end, timezone, restart_allowed
		from patch_maintenance_windows where id = $1`, id).
		Scan(&m.ID, &m.Name, &days, &m.WindowStart, &m.WindowEnd, &m.Timezone, &m.RestartAllowed)
	if noRows(err) {
		return m, errf(ErrInvalid, "the maintenance window does not exist")
	}
	if err != nil {
		return m, err
	}
	_ = json.Unmarshal(days, &m.Days)
	return m, nil
}

// MinRecoveryLen is the shortest declared recovery method accepted.
const MinRecoveryLen = 10

// planInput is everything buildPlan needs, resolved.
type planInput struct {
	NewChange
	Cluster *Cluster
	Targets []Target
	Devices map[uuid.UUID]deviceRef
	Pins    map[string]*Pin
}

type deviceRef struct {
	Host string
	OS   string
}

// validateChange checks the request's own fields (no database).
func validateChange(n *NewChange) error {
	n.Category = strings.TrimSpace(n.Category)
	switch n.Category {
	case CatDatabase, CatWeb, CatMicrocode, CatHypervisor, CatNetwork:
	default:
		return errf(ErrInvalid, "category must be database, web, microcode, hypervisor or network")
	}
	n.Title = clean(n.Title, 200)
	if utf8.RuneCountInString(n.Title) < 3 {
		return errf(ErrInvalid, "a title is required")
	}
	n.Reason = strings.TrimSpace(n.Reason)
	if l := utf8.RuneCountInString(n.Reason); l < 10 || l > 1000 {
		return errf(ErrInvalid, "a reason of 10 to 1000 characters is required; it goes in the audit log")
	}
	if n.Category != CatNetwork || n.Product != "" {
		p, ok := ProductByKey(n.Product)
		if !ok || p.Category != n.Category {
			return errf(ErrInvalid, "product %q is not a %s product", n.Product, n.Category)
		}
	}
	n.TargetVersion = strings.TrimSpace(n.TargetVersion)
	if !versionRe.MatchString(n.TargetVersion) {
		return errf(ErrInvalid, "the target version is required")
	}
	if n.WindowID == uuid.Nil {
		return errf(ErrInvalid, "a maintenance window is required: infrastructure changes run only inside one")
	}
	n.Recovery.Method = strings.TrimSpace(n.Recovery.Method)
	n.Recovery.Limitations = strings.TrimSpace(n.Recovery.Limitations)
	if utf8.RuneCountInString(n.Recovery.Method) < MinRecoveryLen {
		return errf(ErrInvalid, "declare how to recover if the change goes wrong (the recovery method)")
	}
	if n.Recovery.Limitations == "" {
		return errf(ErrInvalid, "declare what the recovery cannot undo (its limitations); no change is assumed reversible")
	}
	if len(n.Recovery.Steps) > 20 {
		return errf(ErrInvalid, "at most 20 recovery steps")
	}
	n.ProbeURL = strings.TrimSpace(n.ProbeURL)
	if n.ProbeURL != "" {
		u, err := url.Parse(n.ProbeURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return errf(ErrInvalid, "the probe URL must be http or https with a host and no credentials")
		}
	}
	if len(n.DeviceIDs) > MaxMembers || len(n.TargetIDs) > MaxMembers {
		return errf(ErrInvalid, "at most %d servers or devices in one change", MaxMembers)
	}
	return nil
}

// configTestToken is the part of a product's config test a patch script
// must contain.
func configTestToken(product string) []string {
	switch product {
	case "nginx":
		return []string{"nginx -t"}
	case "httpd":
		return []string{"configtest", "httpd -t", "apache2ctl -t", "apachectl -t"}
	case "haproxy":
		return []string{"haproxy -c"}
	case "envoy":
		return []string{"--mode validate"}
	}
	return nil
}

// buildPlan turns a validated, resolved request into its steps.
func buildPlan(in planInput) ([]Step, error) {
	var steps []Step
	add := func(s Step) {
		s.Index, s.State = len(steps), StatePending
		steps = append(steps, s)
	}
	pin := func(op string) *Pin { return in.Pins[op] }
	need := func(ops ...string) error {
		for _, op := range ops {
			if in.Pins[op] == nil {
				return errf(ErrInvalid, "this change needs a %s script from the library", op)
			}
		}
		return nil
	}
	dev := func(id uuid.UUID) *uuid.UUID { v := id; return &v }
	gate := func() {
		add(Step{Kind: StepGate, Title: "First unit done: check it, then continue to the rest", Stage: 0})
	}

	// Servers in order: a cluster's sequence, or the devices as listed.
	type unit struct {
		ID        uuid.UUID
		Role      string
		Node      string
		MigrateTo string
	}
	var units []unit
	if in.Cluster != nil {
		for _, m := range in.Cluster.Sequence() {
			units = append(units, unit{ID: m.DeviceID, Role: m.Role, Node: m.Node, MigrateTo: m.MigrateTo})
		}
	} else {
		for _, id := range in.DeviceIDs {
			units = append(units, unit{ID: id, Role: RoleNode})
		}
	}
	host := func(id uuid.UUID) string { return in.Devices[id].Host }
	product := in.Product

	serverSteps := func(u unit, stage int, pre, drain, migrate bool) {
		h := host(u.ID)
		if migrate {
			add(Step{Kind: StepPVE, Op: "migrate", Stage: stage, Host: h, TargetID: &in.Targets[0].ID,
				Arg: u.Node + ">" + u.MigrateTo, Title: "Migrate running VMs off " + u.Node + " to " + u.MigrateTo})
		}
		if pre && pin("precheck") != nil {
			add(Step{Kind: StepScript, Op: "precheck", Stage: stage, Host: h, DeviceID: dev(u.ID), Script: pin("precheck"),
				Title: "Pre-checks on " + h})
		}
		if drain && pin("drain") != nil {
			add(Step{Kind: StepScript, Op: "drain", Stage: stage, Host: h, DeviceID: dev(u.ID), Script: pin("drain"),
				Title: "Drain " + h})
		}
		add(Step{Kind: StepScript, Op: "patch", Stage: stage, Host: h, DeviceID: dev(u.ID), Script: pin("patch"),
			Title: "Patch " + h + " to " + in.TargetVersion})
		if drain && pin("resume") != nil {
			add(Step{Kind: StepScript, Op: "resume", Stage: stage, Host: h, DeviceID: dev(u.ID), Script: pin("resume"),
				Title: "Resume " + h})
		}
		if pin("postcheck") != nil {
			add(Step{Kind: StepScript, Op: "postcheck", Stage: stage, Host: h, DeviceID: dev(u.ID), Script: pin("postcheck"),
				Title: "Post-checks on " + h})
		}
		if in.ProbeURL != "" && (in.Category == CatWeb) {
			add(Step{Kind: StepProbe, Stage: stage, Host: h, Arg: in.ProbeURL, Title: "HTTP probe " + in.ProbeURL})
		}
		title := "Verify " + h + " reports " + product + " " + in.TargetVersion
		if in.Category == CatMicrocode {
			title = "Verify the loaded microcode revision on " + h + " is " + in.TargetVersion + " or later (after its restart)"
		}
		add(Step{Kind: StepVerify, Stage: stage, Host: h, DeviceID: dev(u.ID), Arg: product, Title: title})
	}

	switch {
	case in.Category == CatDatabase:
		if err := need("precheck", "patch", "postcheck"); err != nil {
			return nil, err
		}
		if len(units) == 0 {
			return nil, errf(ErrInvalid, "choose a cluster or a server")
		}
		hasPrimary, replicas := false, 0
		for _, u := range units {
			if u.Role == RolePrimary {
				hasPrimary = true
			} else {
				replicas++
			}
		}
		if hasPrimary && replicas > 0 {
			if err := need("failover"); err != nil {
				return nil, errf(ErrInvalid, "a cluster with a primary and replicas needs a failover script: the primary is patched last, after its role moves to a patched replica")
			}
		}
		for i, u := range units {
			stage := 1
			if i == 0 {
				stage = 0
			}
			if u.Role == RolePrimary && replicas > 0 {
				add(Step{Kind: StepScript, Op: "failover", Stage: 1, Host: host(u.ID), DeviceID: dev(u.ID), Script: pin("failover"),
					Title: "Fail over from " + host(u.ID) + " to a patched replica"})
			}
			serverSteps(u, stage, true, false, false)
			if i == 0 && len(units) > 1 {
				gate()
			}
		}
	case in.Category == CatWeb || in.Category == CatMicrocode:
		if err := need("patch"); err != nil {
			return nil, err
		}
		if len(units) == 0 {
			return nil, errf(ErrInvalid, "choose a cluster or servers")
		}
		for i, u := range units {
			stage := 1
			if i == 0 {
				stage = 0
			}
			serverSteps(u, stage, true, true, false)
			if i == 0 && len(units) > 1 {
				gate()
			}
		}
	case in.Category == CatHypervisor && product == "esxi":
		if len(in.Targets) != 1 || in.Targets[0].Kind != KindVCenter {
			return nil, errf(ErrInvalid, "an ESXi change names one registered vCenter")
		}
		if !vcIDRe.MatchString(in.VCenterCluster) {
			return nil, errf(ErrInvalid, "name the vCenter cluster to remediate")
		}
		t := in.Targets[0]
		for _, s := range []Step{
			{Op: "check", Title: "vLCM pre-remediation check of cluster " + in.VCenterCluster},
			{Op: "apply", Title: "vLCM remediation of cluster " + in.VCenterCluster + " (maintenance mode and DRS evacuation per host, one host at a time)"},
			{Op: "compliance", Title: "vLCM compliance of cluster " + in.VCenterCluster + " after remediation"},
		} {
			s.Kind, s.TargetID, s.Arg, s.Host = StepVLCM, &t.ID, in.VCenterCluster, t.Name
			add(s)
		}
	case in.Category == CatHypervisor && product == "hyper-v":
		if err := need("drain", "patch", "resume"); err != nil {
			return nil, errf(ErrInvalid, "a Hyper-V change needs drain, patch and resume scripts (cluster-aware: drain roles, patch, resume, one node at a time)")
		}
		if in.Cluster == nil {
			return nil, errf(ErrInvalid, "choose the Hyper-V cluster")
		}
		for i, u := range units {
			stage := 1
			if i == 0 {
				stage = 0
			}
			serverSteps(u, stage, true, true, false)
			if i == 0 && len(units) > 1 {
				gate()
			}
		}
	case in.Category == CatHypervisor && product == "proxmox-ve":
		if err := need("patch"); err != nil {
			return nil, err
		}
		if in.Cluster == nil || len(in.Targets) != 1 || in.Targets[0].Kind != KindProxmox {
			return nil, errf(ErrInvalid, "a Proxmox change names the node cluster and one registered Proxmox API")
		}
		for i, u := range units {
			if u.Node == "" || u.MigrateTo == "" || u.Node == u.MigrateTo {
				return nil, errf(ErrInvalid, "each Proxmox member needs its node name and a different node to migrate its VMs to")
			}
			stage := 1
			if i == 0 {
				stage = 0
			}
			serverSteps(u, stage, true, false, true)
			if i == 0 && len(units) > 1 {
				gate()
			}
		}
	case in.Category == CatNetwork:
		if len(in.Targets) == 0 {
			return nil, errf(ErrInvalid, "choose the network devices")
		}
		for i, t := range in.Targets {
			if t.Category != CatNetwork {
				return nil, errf(ErrInvalid, "%s is not a network device", t.Name)
			}
			stage := 1
			if i == 0 {
				stage = 0
			}
			id := t.ID
			add(Step{Kind: StepNet, Op: "backup_before", Stage: stage, TargetID: &id, Host: t.Name, Title: "Back up the configuration of " + t.Name})
			add(Step{Kind: StepNet, Op: "upgrade", Stage: stage, TargetID: &id, Host: t.Name, Title: "Upgrade " + t.Name + " to " + in.TargetVersion})
			add(Step{Kind: StepNet, Op: "backup_after", Stage: stage, TargetID: &id, Host: t.Name, Title: "Health: read " + t.Name + " back and back up its configuration again"})
			add(Step{Kind: StepNet, Op: "diff", Stage: stage, TargetID: &id, Host: t.Name, Title: "Configuration diff of " + t.Name})
			if i == 0 && len(in.Targets) > 1 {
				gate()
			}
		}
	default:
		return nil, errf(ErrInvalid, "no plan for %s %s", in.Category, product)
	}
	return steps, nil
}

// RequestChange validates, resolves and stores a change awaiting approval.
func (s *Service) RequestChange(ctx context.Context, tenantID uuid.UUID, a Actor, n NewChange) (Change, error) {
	if a.UserID == uuid.Nil {
		return Change{}, errf(ErrForbidden, "a change is requested by a person or a token's minter")
	}
	if err := validateChange(&n); err != nil {
		return Change{}, err
	}
	in := planInput{NewChange: n, Devices: map[uuid.UUID]deviceRef{}, Pins: map[string]*Pin{}}
	// Scripts first (outside the transaction: the library has its own).
	for op, id := range map[string]*uuid.UUID{"precheck": n.Scripts.Precheck, "patch": n.Scripts.Patch,
		"postcheck": n.Scripts.Postcheck, "failover": n.Scripts.Failover, "drain": n.Scripts.Drain, "resume": n.Scripts.Resume} {
		if id == nil {
			continue
		}
		if s.hosts == nil {
			return Change{}, errf(ErrNotConfigured, "the script library is not available")
		}
		info, err := s.hosts.Script(ctx, tenantID, *id)
		if err != nil {
			return Change{}, err
		}
		if op == "patch" && n.Category == CatWeb {
			if toks := configTestToken(n.Product); toks != nil {
				found := false
				for _, t := range toks {
					found = found || strings.Contains(info.Body, t)
				}
				if !found {
					return Change{}, errf(ErrInvalid, "the patch script %q must test the configuration (%s) before it restarts the service", info.Name, toks[0])
				}
			}
		}
		in.Pins[op] = &Pin{ID: info.ID, Name: info.Name, Version: info.Version, Digest: info.Digest}
	}
	var out Change
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := loadWindow(ctx, tx, n.WindowID); err != nil {
			return err
		}
		if n.ClusterID != nil {
			c, err := getClusterTx(ctx, tx, *n.ClusterID)
			if err != nil {
				return err
			}
			if c.Product != n.Product {
				return errf(ErrInvalid, "the cluster runs %s, not %s", c.Product, n.Product)
			}
			in.Cluster = &c
			in.DeviceIDs = nil
			for _, m := range c.Members {
				in.DeviceIDs = append(in.DeviceIDs, m.DeviceID)
			}
		}
		if len(in.DeviceIDs) > 0 {
			rows, err := tx.Query(ctx, `select id, hostname, os from devices where id = any($1)`, in.DeviceIDs)
			if err != nil {
				return err
			}
			for rows.Next() {
				var id uuid.UUID
				var d deviceRef
				if err := rows.Scan(&id, &d.Host, &d.OS); err != nil {
					rows.Close()
					return err
				}
				in.Devices[id] = d
			}
			rows.Close()
			if len(in.Devices) != len(in.DeviceIDs) {
				return errf(ErrInvalid, "every server must be an enrolled device")
			}
		}
		for _, id := range n.TargetIDs {
			t, err := scanTarget(tx.QueryRow(ctx, `select `+targetCols+` from infra_targets where id = $1`, id))
			if noRows(err) {
				return errf(ErrInvalid, "device %s is not registered", id)
			}
			if err != nil {
				return err
			}
			in.Targets = append(in.Targets, t)
		}
		plan, err := buildPlan(in)
		if err != nil {
			return err
		}
		id := store.NewID()
		rec, _ := json.Marshal(n.Recovery)
		scr, _ := json.Marshal(n.Scripts)
		rawPlan, _ := json.Marshal(plan)
		devs := in.DeviceIDs
		if devs == nil {
			devs = []uuid.UUID{}
		}
		tids := n.TargetIDs
		if tids == nil {
			tids = []uuid.UUID{}
		}
		if _, err := tx.Exec(ctx, `insert into infra_changes (id, tenant_id, category, title, product, target_version,
			cluster_id, device_ids, target_ids, window_id, recovery, scripts, probe_url, plan, status, reason,
			requested_by, requested_by_id) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
			id, tenantID, n.Category, n.Title, n.Product, n.TargetVersion, n.ClusterID, devs, tids, n.WindowID,
			rec, scr, n.ProbeURL, rawPlan, StatusPending, n.Reason, a.Email, a.UserID); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, a, "infra.change_requested", "infra_change", id.String(), map[string]any{
			"category": n.Category, "product": n.Product, "target_version": n.TargetVersion, "title": n.Title,
			"reason": n.Reason, "steps": len(plan), "servers": len(in.DeviceIDs), "devices": len(n.TargetIDs),
			"window_id": n.WindowID.String(), "recovery": n.Recovery.Method}); err != nil {
			return err
		}
		out, err = getChangeTx(ctx, tx, id, false)
		return err
	})
	return out, err
}

func getChangeTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, lock bool) (Change, error) {
	q := `select ` + changeCols + ` from infra_changes where id = $1`
	if lock {
		q += ` for update`
	}
	c, err := scanChange(tx.QueryRow(ctx, q, id))
	if noRows(err) {
		return c, errf(ErrNotFound, "change")
	}
	if err != nil {
		return c, err
	}
	var name string
	if err := tx.QueryRow(ctx, `select name from patch_maintenance_windows where id = $1`, c.WindowID).Scan(&name); err == nil {
		c.WindowName = name
	}
	return c, nil
}

// GetChange returns one change.
func (s *Service) GetChange(ctx context.Context, tenantID, id uuid.UUID) (Change, error) {
	var c Change
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		c, err = getChangeTx(ctx, tx, id, false)
		return err
	})
	return c, err
}

// ListChanges returns changes, newest first, optionally one category.
func (s *Service) ListChanges(ctx context.Context, tenantID uuid.UUID, category string) ([]Change, error) {
	out := []Change{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+changeCols+` from infra_changes where ($1 = '' or category = $1)
			order by created_at desc limit 200`, category)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanChange(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Decide approves or rejects a pending change. The approver is a person
// signed in, and not the requester (also a CHECK in 0600).
func (s *Service) Decide(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID, approve bool, note string) (Change, error) {
	if a.Machine || a.UserID == uuid.Nil {
		return Change{}, errf(ErrForbidden, "an infrastructure change is decided by a person signed in to the console, not by an API token")
	}
	var out Change
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		c, err := getChangeTx(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if c.Status != StatusPending {
			return errf(ErrConflict, "the change is %s, not awaiting approval", c.Status)
		}
		if c.RequestedByID == a.UserID {
			return errf(ErrForbidden, "the requester cannot decide their own change; a second person must")
		}
		note = clean(note, 1000)
		status, action := StatusRejected, "infra.change_rejected"
		if approve {
			if _, err := loadWindow(ctx, tx, c.WindowID); err != nil {
				return err
			}
			status, action = StatusApproved, "infra.change_approved"
		}
		now := s.now()
		var finished *time.Time
		if !approve {
			finished = &now
		}
		if _, err := tx.Exec(ctx, `update infra_changes set status = $2, approved_by = $3, approved_by_id = $4,
			approved_at = $5, decision_note = $6, updated_at = $5, finished_at = $7 where id = $1`,
			id, status, a.Email, a.UserID, now, note, finished); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, a, action, "infra_change", id.String(), map[string]any{
			"title": c.Title, "requested_by": c.RequestedBy, "note": note, "recovery": c.Recovery.Method}); err != nil {
			return err
		}
		out, err = getChangeTx(ctx, tx, id, false)
		return err
	})
	return out, err
}

// Cancel withdraws a change that has not started a step.
func (s *Service) Cancel(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID) (Change, error) {
	return s.finish(ctx, tenantID, a, id, StatusCancelled, "infra.change_cancelled", func(c Change) error {
		if c.Status != StatusPending && c.Status != StatusApproved {
			return errf(ErrConflict, "only a change that has not started can be cancelled; halt a running one")
		}
		for _, st := range c.Plan {
			if st.State != StatePending {
				return errf(ErrConflict, "the change has started; halt it instead")
			}
		}
		return nil
	})
}

// Halt stops a change: no further step starts. A step already running on a
// device or a vendor (a script, a firmware install, a vLCM task) is not
// interrupted: there is no safe way to, and the console says so.
func (s *Service) Halt(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID, note string) (Change, error) {
	return s.finish(ctx, tenantID, a, id, StatusHalted, "infra.change_halted", func(c Change) error {
		if !c.Active() {
			return errf(ErrConflict, "the change is %s", c.Status)
		}
		return nil
	}, note)
}

func (s *Service) finish(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID, status, action string, check func(Change) error, note ...string) (Change, error) {
	var out Change
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		c, err := getChangeTx(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := check(c); err != nil {
			return err
		}
		msg := ""
		if len(note) > 0 {
			msg = clean(note[0], 500)
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `update infra_changes set status = $2, error = case when $3 = '' then error else $3 end,
			updated_at = $4, finished_at = $4 where id = $1`, id, status, msg, now); err != nil {
			return err
		}
		running := ""
		if c.CurrentStep < len(c.Plan) && c.Plan[c.CurrentStep].State == StateRunning {
			running = c.Plan[c.CurrentStep].Title
		}
		if err := s.audit(ctx, tx, tenantID, a, action, "infra_change", id.String(), map[string]any{
			"title": c.Title, "note": msg, "step_in_flight": running}); err != nil {
			return err
		}
		out, err = getChangeTx(ctx, tx, id, false)
		return err
	})
	return out, err
}

// Continue answers a step waiting for an operator: the stage gate after the
// first unit, or a guided manual step the operator has done. A person
// signed in, and not an API token.
func (s *Service) Continue(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID, note string) (Change, error) {
	if a.Machine || a.UserID == uuid.Nil {
		return Change{}, errf(ErrForbidden, "a person signed in to the console continues a change")
	}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		c, err := getChangeTx(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !c.Active() || c.CurrentStep >= len(c.Plan) || c.Plan[c.CurrentStep].State != StateOperator {
			return errf(ErrConflict, "the change is not waiting for an operator")
		}
		st := &c.Plan[c.CurrentStep]
		now := s.now()
		st.ConfirmedBy = a.Email
		if st.Kind == StepNet && st.Op == "upgrade" {
			// The operator says the manual upgrade is done: the engine now
			// reads the version back before it goes on.
			st.State, st.Job, st.Message = StateRunning, "manual", "Confirmed by "+a.Email+"; reading the version back"
		} else {
			st.State, st.FinishedAt, st.Message = StateOK, &now, "Continued by "+a.Email
			c.CurrentStep++
		}
		if err := saveChangeTx(ctx, tx, &c, StatusRunning, now); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, a, "infra.change_continued", "infra_change", id.String(), map[string]any{
			"title": c.Title, "step": st.Title, "note": clean(note, 500)})
	})
	if err != nil {
		return Change{}, err
	}
	return s.Advance(ctx, tenantID, id)
}

func saveChangeTx(ctx context.Context, tx pgx.Tx, c *Change, status string, now time.Time) error {
	raw, err := json.Marshal(c.Plan)
	if err != nil {
		return err
	}
	var finished *time.Time
	switch status {
	case StatusSucceeded, StatusFailed, StatusHalted:
		finished = &now
	}
	c.Status = status
	_, err = tx.Exec(ctx, `update infra_changes set plan = $2, current_step = $3, status = $4, error = $5,
		updated_at = $6, finished_at = coalesce(finished_at, $7) where id = $1`,
		c.ID, raw, c.CurrentStep, status, c.Error, now, finished)
	return err
}

// recoveryHint is what a failed change says about going back.
func recoveryHint(c Change) string {
	return fmt.Sprintf("Declared recovery: %s (limitations: %s)", c.Recovery.Method, c.Recovery.Limitations)
}
