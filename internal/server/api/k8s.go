package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/containers"
	"github.com/dataspace-security/dssone/internal/server/k8s"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Kubernetes (PRD 7.17, 14): cluster connections, inventory and readiness
// reads, and rolling node maintenance. A read-only connection needs
// container.manage; allowing the maintenance writes, and everything about a
// maintenance run, needs cluster.maintain (owner-only by default).

type clusterIn struct {
	Name         string `json:"name"`
	APIURL       string `json:"api_url"`
	CAPEM        string `json:"ca_pem"`
	Token        string `json:"token"`
	WriteEnabled bool   `json:"write_enabled"`
}

func (s *Server) handleListK8sClusters(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListK8sClusters(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"clusters": list})
}

func (s *Server) handlePutCluster(w http.ResponseWriter, r *http.Request) {
	var in clusterIn
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	perm := rbac.ContainerManage
	if in.WriteEnabled {
		perm = rbac.ClusterMaintain
	}
	p, ok := s.require(w, r, perm)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	id := uuid.New()
	creating := r.PathValue("id") == ""
	if !creating {
		var err error
		if id, err = uuid.Parse(r.PathValue("id")); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed cluster id")
			return
		}
		// Turning writes off is always allowed with container.manage;
		// keeping or turning them on needs cluster.maintain (checked above).
	}
	api, err := k8s.CheckAPIURL(in.APIURL)
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case err != nil:
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	case in.Name == "" || len(in.Name) > 100:
		writeError(w, r, http.StatusBadRequest, "a name of up to 100 characters is required")
		return
	case creating && strings.TrimSpace(in.Token) == "":
		writeError(w, r, http.StatusBadRequest, "a service-account token is required")
		return
	case len(in.Token) > 16000 || len(in.CAPEM) > 20000:
		writeError(w, r, http.StatusBadRequest, "a field is too long")
		return
	}
	if err := k8s.CheckCA(in.CAPEM); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var sealed []byte
	if t := strings.TrimSpace(in.Token); t != "" {
		if sealed, err = s.sealer.Seal(r.Context(), []byte(t)); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	c := store.K8sCluster{ID: id, Name: in.Name, APIURL: api, CAPEM: in.CAPEM, WriteEnabled: in.WriteEnabled}
	if err := s.db.PutK8sCluster(r.Context(), p.TenantID, c, sealed, p.UserID); errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "k8s.cluster_saved", "k8s_cluster", id.String(), map[string]any{
		"name": in.Name, "api_url": api, "write_enabled": in.WriteEnabled, "token_changed": sealed != nil})
	writeJSON(w, r, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) handleDeleteK8sCluster(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed cluster id")
		return
	}
	if err := s.db.DeleteK8sCluster(r.Context(), p.TenantID, id); errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "k8s.cluster_deleted", "k8s_cluster", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) clusterClient(ctx context.Context, tenantID, id uuid.UUID) (store.K8sCluster, *k8s.Client, error) {
	c, sealed, err := s.db.K8sClusterWithToken(ctx, tenantID, id)
	if err != nil {
		return c, nil, err
	}
	if s.sealer == nil {
		return c, nil, errors.New("a key encryption key is not configured")
	}
	tok, err := s.sealer.Open(ctx, sealed)
	if err != nil {
		return c, nil, err
	}
	cl := &k8s.Client{APIURL: c.APIURL, Token: string(tok), CAPEM: c.CAPEM, Write: c.WriteEnabled,
		HTTP: s.outboundHTTP, Dial: s.siemReach.DialContext(15 * time.Second)}
	return c, cl, nil
}

// linkNodes sets each node's DeviceID from the workspace's devices: by
// machine id first, then by host name (case-insensitive, also the short
// name before the first dot).
func linkNodes(nodes []k8s.Node, devices []store.NodeDevice) {
	byMID, byHost := map[string]string{}, map[string]string{}
	for _, d := range devices {
		if d.MachineID != "" {
			byMID[strings.ToLower(d.MachineID)] = d.ID.String()
		}
		h := strings.ToLower(d.Hostname)
		byHost[h] = d.ID.String()
		if short, _, ok := strings.Cut(h, "."); ok {
			if _, taken := byHost[short]; !taken {
				byHost[short] = d.ID.String()
			}
		}
	}
	for i := range nodes {
		n := &nodes[i]
		switch {
		case n.MachineID != "" && byMID[strings.ToLower(n.MachineID)] != "":
			n.DeviceID = byMID[strings.ToLower(n.MachineID)]
		case byHost[strings.ToLower(n.Name)] != "":
			n.DeviceID = byHost[strings.ToLower(n.Name)]
		default:
			short, _, _ := strings.Cut(strings.ToLower(n.Name), ".")
			n.DeviceID = byHost[short]
		}
	}
}

func (s *Server) handleReadCluster(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed cluster id")
		return
	}
	_, cl, err := s.clusterClient(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	inv, err := cl.Read(ctx, time.Now())
	if err != nil {
		_ = s.db.NoteK8sReadError(r.Context(), p.TenantID, id, err.Error())
		writeError(w, r, http.StatusBadGateway, err.Error())
		return
	}
	devices, err := s.db.DevicesForNodeLink(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	linkNodes(inv.Nodes, devices)
	var running []store.RunningImageRow
	for _, ri := range inv.Running {
		ref, _ := containers.SplitRef(ri.Image)
		if ref == "" {
			continue
		}
		running = append(running, store.RunningImageRow{Ref: ref, Digest: ri.Digest, Namespace: ri.Namespace, Image: ri.Image, Pods: ri.Pods})
	}
	b, _ := json.Marshal(inv)
	if err := s.db.SaveK8sInventory(r.Context(), p.TenantID, id, b, running, inv.ReadAt); err != nil {
		s.fail(w, r, err)
		return
	}
	opened, resolved, err := s.trackRemediation(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "k8s.cluster_read", "k8s_cluster", id.String(), map[string]any{
		"nodes": len(inv.Nodes), "running_images": len(running), "remediations_opened": opened, "remediations_resolved": resolved})
	writeJSON(w, r, http.StatusOK, map[string]any{"inventory": inv, "remediations_opened": opened, "remediations_resolved": resolved})
}

func (s *Server) handleListMaintenance(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed cluster id")
		return
	}
	list, err := s.db.ListMaintenanceRuns(r.Context(), tenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"runs": list})
}

// handleCreateMaintenance files a run over the named nodes (in order),
// waiting for a second person's approval. The cluster connection must
// allow writes.
func (s *Server) handleCreateMaintenance(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ClusterMaintain)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed cluster id")
		return
	}
	var in struct {
		Nodes []string `json:"nodes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || len(in.Nodes) == 0 || len(in.Nodes) > 500 {
		writeError(w, r, http.StatusBadRequest, "nodes: the node names to maintain, in order (1 to 500)")
		return
	}
	c, _, err := s.db.K8sClusterWithToken(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if !c.WriteEnabled {
		writeError(w, r, http.StatusConflict, "this cluster connection is read-only; an owner must allow maintenance writes first")
		return
	}
	var inv k8s.Inventory
	if len(c.Inventory) == 0 || json.Unmarshal(c.Inventory, &inv) != nil {
		writeError(w, r, http.StatusConflict, "read the cluster first, so the nodes are known")
		return
	}
	known := map[string]k8s.Node{}
	for _, n := range inv.Nodes {
		known[n.Name] = n
	}
	seen := map[string]bool{}
	var steps []k8s.NodeStep
	for _, name := range in.Nodes {
		n, ok := known[name]
		if !ok || seen[name] {
			writeError(w, r, http.StatusBadRequest, "node "+name+" is not in the last read, or is named twice")
			return
		}
		seen[name] = true
		steps = append(steps, k8s.NodeStep{Name: name, DeviceID: n.DeviceID})
	}
	run := k8s.NewRun(steps)
	b, _ := json.Marshal(run)
	row := store.MaintenanceRunRow{ID: uuid.New(), ClusterID: id, State: run.State, Run: b, RequestedBy: p.UserID, RequestedEmail: p.Email}
	if err := s.db.CreateMaintenanceRun(r.Context(), p.TenantID, row); errors.Is(err, store.ErrMaintenanceActive) {
		writeError(w, r, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "k8s.maintenance_requested", "k8s_maintenance", row.ID.String(), map[string]any{"cluster": id.String(), "nodes": in.Nodes})
	writeJSON(w, r, http.StatusCreated, row)
}

// errMaintenanceState is an action the run's state does not allow.
type errMaintenanceState string

func (e errMaintenanceState) Error() string { return string(e) }

// handleMaintenanceAction approves, rejects, pauses, resumes, cancels or
// advances one run. Approval must come from someone other than the
// requester (also a database check).
func (s *Server) handleMaintenanceAction(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ClusterMaintain)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed run id")
		return
	}
	action := r.PathValue("action")
	now := time.Now().UTC()
	row, err := s.db.UpdateMaintenanceRun(r.Context(), p.TenantID, id, func(m *store.MaintenanceRunRow) error {
		var run k8s.Run
		if err := json.Unmarshal(m.Run, &run); err != nil {
			return err
		}
		switch action {
		case "approve":
			if m.State != k8s.RunAwaitingApproval {
				return errMaintenanceState("only a run awaiting approval can be approved")
			}
			if m.RequestedBy == p.UserID {
				return errMaintenanceState("a second person must approve a maintenance run")
			}
			run.State = k8s.RunRunning
			m.ApprovedBy, m.ApprovedEmail = &p.UserID, p.Email
			run.Log = append(run.Log, k8s.LogEntry{At: now, Text: "approved by " + p.Email})
		case "reject":
			if m.State != k8s.RunAwaitingApproval {
				return errMaintenanceState("only a run awaiting approval can be rejected")
			}
			run.State = k8s.RunRejected
			run.Log = append(run.Log, k8s.LogEntry{At: now, Text: "rejected by " + p.Email})
		case "pause":
			if m.State != k8s.RunRunning {
				return errMaintenanceState("only a running run can be paused")
			}
			run.State, run.Detail = k8s.RunPaused, "paused by "+p.Email
			run.Log = append(run.Log, k8s.LogEntry{At: now, Text: "paused by " + p.Email})
		case "resume":
			if m.State != k8s.RunPaused {
				return errMaintenanceState("only a paused run can be resumed")
			}
			run.State, run.Detail = k8s.RunRunning, ""
			// The step's clock restarts, so a timeout that paused it does
			// not fire again at once.
			if run.Current < len(run.Nodes) {
				run.Nodes[run.Current].StartedAt = now
			}
			run.Log = append(run.Log, k8s.LogEntry{At: now, Text: "resumed by " + p.Email})
		case "cancel":
			if m.State == k8s.RunCompleted || m.State == k8s.RunCancelled || m.State == k8s.RunRejected {
				return errMaintenanceState("the run has already ended")
			}
			run.State = k8s.RunCancelled
			run.Log = append(run.Log, k8s.LogEntry{At: now, Text: "cancelled by " + p.Email + "; a cordoned node stays cordoned until uncordoned"})
		default:
			return errMaintenanceState("action is approve, reject, pause, resume or cancel")
		}
		m.State = run.State
		m.Run, _ = json.Marshal(run)
		return nil
	})
	var es errMaintenanceState
	switch {
	case errors.As(err, &es):
		writeError(w, r, http.StatusConflict, es.Error())
		return
	case errors.Is(err, store.ErrContainerNotFound):
		writeError(w, r, http.StatusNotFound, "not found")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "k8s.maintenance_"+action, "k8s_maintenance", id.String(), map[string]any{"state": row.State})
	writeJSON(w, r, http.StatusOK, row)
}

// patchGate answers the maintenance patch step from the patch store.
type patchGate struct {
	db       *store.DB
	tenantID uuid.UUID
}

func (g patchGate) Patched(ctx context.Context, deviceID string, since time.Time) (bool, string, error) {
	id, err := uuid.Parse(deviceID)
	if err != nil {
		return false, "", err
	}
	return g.db.DevicePatched(ctx, g.tenantID, id, since)
}

// StepMaintenance advances one running run by one step. The cluster call is
// made inside the run's row lock, so the console's pause and the sweep
// cannot interleave; a cluster call is bounded by the client's timeout.
func (s *Server) StepMaintenance(ctx context.Context, tenantID, id uuid.UUID) error {
	_, err := s.db.UpdateMaintenanceRun(ctx, tenantID, id, func(m *store.MaintenanceRunRow) error {
		if m.State != k8s.RunRunning {
			return nil
		}
		var run k8s.Run
		if err := json.Unmarshal(m.Run, &run); err != nil {
			return err
		}
		_, cl, err := s.clusterClient(ctx, tenantID, m.ClusterID)
		if err != nil {
			return err
		}
		k8s.Step(ctx, &run, cl, patchGate{db: s.db, tenantID: tenantID}, time.Now())
		m.State = run.State
		m.Run, _ = json.Marshal(run)
		return nil
	})
	return err
}

// RunMaintenanceSweep advances every running maintenance run every
// interval until ctx ends. main.go runs it on console replicas.
func (s *Server) RunMaintenanceSweep(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		runs, err := s.db.RunningMaintenanceRuns(ctx)
		if err != nil {
			s.log.Warn("maintenance sweep: list failed", "err", err)
			continue
		}
		for _, r := range runs {
			if err := s.StepMaintenance(ctx, r.TenantID, r.ID); err != nil {
				s.log.Warn("maintenance sweep: step failed", "tenant", r.TenantID, "run", r.ID, "err", err)
			}
		}
	}
}
