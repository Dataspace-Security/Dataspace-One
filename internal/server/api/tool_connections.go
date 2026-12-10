package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/integrations"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Connected tools (PRD Part D 20): EDR, hypervisors and Zabbix.
//
//	GET    /api/v1/integrations/tools                    any member: the connections and their health
//	PUT    /api/v1/integrations/tools                    admin; integration.change two-person gate; audited
//	DELETE /api/v1/integrations/tools/{name}             admin; integration.change gate; audited
//	POST   /api/v1/integrations/tools/{name}/test        admin; audited
//	POST   /api/v1/integrations/tools/{name}/sync        admin; read now; audited
//	GET    /api/v1/integrations/tools/{name}/assets      any member: hosts and VMs read, with their device
//	GET    /api/v1/integrations/tools/{name}/actions     any member: containment requests
//	POST   /api/v1/integrations/tools/{name}/actions     device.isolate / device.release: request
//	                                                     containment; always waits for a second person
//	GET    /api/v1/devices/{id}/integrations             any member: what the tools know about a device
//	GET    /api/v1/integrations/health                   any member: every named integration's health
//	GET    /api/v1/monitoring/zabbix                     any member (an API key, from a Zabbix HTTP agent
//	                                                     item): the health items as JSON
//
// A connection is the same shape of risk as a SIEM destination -- our
// servers connect to an address a tenant typed, with a credential they
// gave -- and gets the same treatment: the address checked at save, the
// guard at connect, the credential sealed and never returned, and every
// change audited and, where the workspace asks, held for a second person.

type toolRequest struct {
	Kind            string          `json:"kind"`
	Name            string          `json:"name"`
	URL             string          `json:"url"`
	Config          json.RawMessage `json:"config,omitempty"`
	Secret          string          `json:"secret,omitempty"`
	Enabled         *bool           `json:"enabled,omitempty"`
	ActionsEnabled  *bool           `json:"actions_enabled,omitempty"`
	IntervalMinutes *int            `json:"interval_minutes,omitempty"`
}

func (s *Server) toolRoutes() {
	s.mux.Handle("GET /api/v1/integrations/tools", s.authenticated(s.handleListTools))
	s.mux.Handle("PUT /api/v1/integrations/tools", s.authenticated(s.handlePutTool))
	s.mux.Handle("DELETE /api/v1/integrations/tools/{name}", s.authenticated(s.handleDeleteTool))
	s.mux.Handle("POST /api/v1/integrations/tools/{name}/test", s.authenticated(s.handleTestTool))
	s.mux.Handle("POST /api/v1/integrations/tools/{name}/sync", s.authenticated(s.handleSyncTool))
	s.mux.Handle("GET /api/v1/integrations/tools/{name}/assets", s.authenticated(s.handleToolAssets))
	s.mux.Handle("GET /api/v1/integrations/tools/{name}/actions", s.authenticated(s.handleToolActions))
	s.mux.Handle("POST /api/v1/integrations/tools/{name}/actions", s.authenticated(s.handleRequestEDRAction))
	s.mux.Handle("GET /api/v1/devices/{id}/integrations", s.authenticated(s.handleDeviceTools))
	s.mux.Handle("GET /api/v1/integrations/health", s.authenticated(s.handleIntegrationsHealth))
	s.mux.Handle("GET /api/v1/monitoring/zabbix", s.authenticated(s.handleZabbixItems))
	s.changes.Register(store.ChangeActionEDRResponse, s.edrResponseExecutor())
}

func (s *Server) toolService() *integrations.Service {
	return &integrations.Service{DB: s.db, Sealer: s.sealer, Reach: s.siemReach}
}

func (s *Server) handleListTools(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListToolConnections(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connections": list, "kinds": integrations.Kinds})
}

func (s *Server) handlePutTool(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "tools.put", nil, nil, "save a connected tool") {
		return
	}
	var req toolRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	c, err := s.validateTool(req)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, integrations.UserMessage(err))
		return
	}
	c.TenantID = p.TenantID

	stored, getErr := s.db.GetToolConnection(r.Context(), p.TenantID, c.Name)
	if getErr != nil && !errors.Is(getErr, store.ErrToolConnectionNotFound) {
		s.fail(w, r, getErr)
		return
	}
	if req.Secret != "" {
		if !integrations.NeedsSecret(c.Kind) {
			writeError(w, r, http.StatusBadRequest, integrations.VendorName(c.Kind)+" takes no credential")
			return
		}
		if s.sealer == nil {
			writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
			return
		}
		sealed, err := s.sealer.Seal(r.Context(), []byte(req.Secret))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		c.SecretSealed = sealed
	} else if integrations.NeedsSecret(c.Kind) && (getErr != nil || !stored.HasSecret || stored.Kind != c.Kind) {
		writeError(w, r, http.StatusBadRequest, toolCredentialHint(c.Kind))
		return
	}

	saved, err := s.db.PutToolConnection(r.Context(), c, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The address and settings are in the audit entry; the credential never is.
	s.auditOn(r, p, "integration.configure", "tool_connection", saved.Name, map[string]any{
		"kind": saved.Kind, "url": saved.URL, "enabled": saved.Enabled,
		"actions_enabled": saved.ActionsEnabled, "interval_minutes": saved.IntervalMinutes,
		"credential_changed": req.Secret != "", "created": getErr != nil,
	})
	writeJSON(w, r, http.StatusOK, saved)
}

// validateTool checks a connection before it is stored.
func (s *Server) validateTool(req toolRequest) (store.ToolConnection, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !siemNameRe.MatchString(name) {
		return store.ToolConnection{}, errors.New("name must be 2-63 characters of a-z, 0-9, _ or -")
	}
	kind := strings.TrimSpace(req.Kind)
	if !integrations.ValidKind(kind) {
		return store.ToolConnection{}, fmt.Errorf("kind must be one of %s", strings.Join(integrations.Kinds, ", "))
	}
	host, err := integrations.CheckAddress(kind, req.URL, s.siemReach)
	if err != nil {
		return store.ToolConnection{}, err
	}
	if host != "" {
		if err := s.siemAddrOK(host); err != nil {
			return store.ToolConnection{}, err
		}
	}
	cfg, err := integrations.Parse(kind, req.Config)
	if err != nil {
		return store.ToolConnection{}, err
	}
	rawCfg, _ := json.Marshal(cfg)
	c := store.ToolConnection{Kind: kind, Name: name, URL: strings.TrimRight(strings.TrimSpace(req.URL), "/"),
		Config: rawCfg, Enabled: true, IntervalMinutes: 60}
	if kind == integrations.KindZabbix {
		c.IntervalMinutes = 5
	}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.ActionsEnabled != nil {
		if *req.ActionsEnabled && !integrations.IsEDR(kind) {
			return store.ToolConnection{}, errors.New("only an EDR connection can contain hosts")
		}
		c.ActionsEnabled = *req.ActionsEnabled
	}
	if req.IntervalMinutes != nil {
		if *req.IntervalMinutes < 5 || *req.IntervalMinutes > 1440 {
			return store.ToolConnection{}, errors.New("interval_minutes must be between 5 and 1440")
		}
		c.IntervalMinutes = *req.IntervalMinutes
	}
	return c, nil
}

func toolCredentialHint(kind string) string {
	switch kind {
	case integrations.KindMDE:
		return "a Defender for Endpoint connection needs the app registration's client secret"
	case integrations.KindCrowdStrike:
		return "a CrowdStrike connection needs the API client's secret"
	case integrations.KindSentinelOne:
		return "a SentinelOne connection needs an API token from a service user"
	case integrations.KindVCenter:
		return "a vCenter connection needs the read-only user's password"
	case integrations.KindProxmox:
		return "a Proxmox connection needs the API token's secret value"
	}
	return "this connection needs its credential"
}

func (s *Server) handleDeleteTool(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "tools.delete",
		map[string]string{"name": name}, []byte{}, "remove connected tool "+name) {
		return
	}
	if err := s.db.DeleteToolConnection(r.Context(), p.TenantID, name); err != nil {
		if errors.Is(err, store.ErrToolConnectionNotFound) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "integration.delete", "tool_connection", name, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": name})
}

func (s *Server) toolByName(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) (store.ToolConnection, bool) {
	c, err := s.db.GetToolConnection(r.Context(), tenantID, r.PathValue("name"))
	if errors.Is(err, store.ErrToolConnectionNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return c, false
	}
	if err != nil {
		s.fail(w, r, err)
		return c, false
	}
	return c, true
}

func (s *Server) handleTestTool(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	c, ok := s.toolByName(w, r, p.TenantID)
	if !ok {
		return
	}
	msg, err := s.toolService().Test(r.Context(), c)
	s.auditOn(r, p, "integration.test", "tool_connection", c.Name, map[string]any{"kind": c.Kind, "ok": err == nil})
	if err != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": integrations.UserMessage(err)})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *Server) handleSyncTool(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	c, ok := s.toolByName(w, r, p.TenantID)
	if !ok {
		return
	}
	res, err := s.toolService().Sync(r.Context(), c)
	s.auditOn(r, p, "integration.sync", "tool_connection", c.Name, map[string]any{
		"kind": c.Kind, "ok": err == nil, "seen": res.Seen, "mapped": res.Mapped,
	})
	if err != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": integrations.UserMessage(err)})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleToolAssets(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	c, ok := s.toolByName(w, r, tenantID)
	if !ok {
		return
	}
	assets, err := s.db.ToolAssets(r.Context(), tenantID, c.ID, 2000)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"assets": assets})
}

func (s *Server) handleToolActions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	c, ok := s.toolByName(w, r, tenantID)
	if !ok {
		return
	}
	actions, err := s.db.ListEDRActions(r.Context(), tenantID, c.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"actions": actions})
}

func (s *Server) handleDeviceTools(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid device id")
		return
	}
	assets, err := s.db.DeviceToolAssets(r.Context(), tenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"assets": assets})
}

// --- EDR containment -----------------------------------------------------------

// edrActionParams is what the change request carries. The connection and
// host are named by id, so an approval cannot be redirected by renaming.
type edrActionParams struct {
	ActionID     uuid.UUID `json:"action_id"`
	ConnectionID uuid.UUID `json:"connection_id"`
	Connection   string    `json:"connection"`
	Kind         string    `json:"kind"`
	ExternalID   string    `json:"external_id"`
	Hostname     string    `json:"hostname"`
	Action       string    `json:"action"`
}

// handleRequestEDRAction files a containment request. It never acts: the
// request always waits for a second person (edr.response has no direct
// mode), and the vendor is called only by the executor once they approve.
func (s *Server) handleRequestEDRAction(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ExternalID string `json:"external_id"`
		Action     string `json:"action"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	perm := rbac.DeviceIsolate
	if body.Action == integrations.ActionRelease {
		perm = rbac.DeviceRelease
	} else if body.Action != integrations.ActionIsolate {
		writeError(w, r, http.StatusBadRequest, "action must be isolate or release")
		return
	}
	p, ok := s.require(w, r, perm)
	if !ok {
		return
	}
	c, ok := s.toolByName(w, r, p.TenantID)
	if !ok {
		return
	}
	if !integrations.IsEDR(c.Kind) {
		writeError(w, r, http.StatusBadRequest, integrations.VendorName(c.Kind)+" cannot contain hosts")
		return
	}
	if !c.Enabled || !c.ActionsEnabled {
		writeError(w, r, http.StatusConflict, "containment is switched off for this connection; an admin can allow it in the connection's settings")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) < changeapproval.MinReasonLen {
		writeError(w, r, http.StatusBadRequest, "a reason of at least 10 characters is required; the approver reads it")
		return
	}
	asset, err := s.db.ToolAsset(r.Context(), p.TenantID, c.ID, strings.TrimSpace(body.ExternalID))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "this connection has not reported that host")
		return
	}
	params := edrActionParams{ActionID: store.NewID(), ConnectionID: c.ID, Connection: c.Name, Kind: c.Kind,
		ExternalID: asset.ExternalID, Hostname: asset.Hostname, Action: body.Action}
	a, err := s.changes.Request(r.Context(), p, store.ChangeActionEDRResponse, params,
		fmt.Sprintf("%s %s through %s: %s", integrations.ActionName(c.Kind, body.Action), asset.Hostname, c.Name, reason))
	if err != nil {
		s.changeError(w, r, err)
		return
	}
	approvalID := a.ID
	if err := s.db.InsertEDRAction(r.Context(), p.TenantID, store.EDRAction{ID: params.ActionID, ConnectionID: c.ID,
		ExternalID: asset.ExternalID, DeviceID: asset.DeviceID, Hostname: asset.Hostname, Action: body.Action,
		ApprovalID: &approvalID, Reason: reason, RequestedBy: &p.UserID}); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "edr.action.request", "tool_connection", c.Name, map[string]any{
		"kind": c.Kind, "action": body.Action, "external_id": asset.ExternalID, "hostname": asset.Hostname,
		"device_id": asset.DeviceID, "approval_id": a.ID,
	})
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"approval_id": a.ID, "action_id": params.ActionID, "status": a.Status, "expires_at": a.ExpiresAt,
		"message": "This needs a second person to approve it. Nothing is sent to " + integrations.VendorName(c.Kind) + " until they do.",
	})
}

// edrResponseExecutor calls the EDR once a second person approves. The
// connection is re-read, so a connection deleted, disabled or with
// containment switched off since the request was filed does nothing.
func (s *Server) edrResponseExecutor() changeapproval.Executor {
	return changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var p edrActionParams
			if err := json.Unmarshal(raw, &p); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if p.ConnectionID == uuid.Nil || p.ActionID == uuid.Nil || p.ExternalID == "" ||
				(p.Action != integrations.ActionIsolate && p.Action != integrations.ActionRelease) {
				return fmt.Errorf("%w: incomplete EDR action", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			var p edrActionParams
			if err := json.Unmarshal(a.Params, &p); err != nil {
				return err
			}
			ref, err := s.runEDRAction(ctx, approver.TenantID, p, a.Reason)
			status, msg := "sent", ""
			if err != nil {
				status, msg = "failed", integrations.UserMessage(err)
			}
			approverID := approver.UserID
			_ = s.db.FinishEDRAction(ctx, approver.TenantID, p.ActionID, status, &approverID, ref, msg)
			detail, _ := json.Marshal(map[string]any{
				"connection": p.Connection, "kind": p.Kind, "action": p.Action, "external_id": p.ExternalID,
				"hostname": p.Hostname, "approval_id": a.ID, "requested_by": a.RequestedByEmail,
				"ok": err == nil, "vendor_ref": ref, "error": msg,
			})
			uid := approver.UserID
			_, _ = s.db.AppendAudit(ctx, store.AuditEntry{TenantID: approver.TenantID, ActorID: &uid,
				ActorEmail: approver.Email, Action: "edr.action", TargetType: "tool_connection",
				TargetID: p.Connection, Detail: detail})
			return err
		},
	}
}

func (s *Server) runEDRAction(ctx context.Context, tenantID uuid.UUID, p edrActionParams, reason string) (string, error) {
	list, err := s.db.ListToolConnections(ctx, tenantID)
	if err != nil {
		return "", err
	}
	var c *store.ToolConnection
	for i := range list {
		if list[i].ID == p.ConnectionID {
			c = &list[i]
		}
	}
	if c == nil {
		return "", errors.New("the connection was removed after the request was filed")
	}
	if !c.Enabled || !c.ActionsEnabled {
		return "", errors.New("containment was switched off on this connection after the request was filed")
	}
	full, err := s.db.GetToolConnection(ctx, tenantID, c.Name)
	if err != nil {
		return "", err
	}
	conn, err := s.toolService().Conn(ctx, full)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	comment := "DSS One: " + reason
	if len(comment) > 900 {
		comment = comment[:900]
	}
	return integrations.Respond(ctx, conn, p.ExternalID, p.Action, comment)
}

// --- Health --------------------------------------------------------------------

// integrationHealth is one named integration on the health page.
type integrationHealth struct {
	Area      string     `json:"area"` // siem | ticketing | tool
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	Enabled   bool       `json:"enabled"`
	Health    string     `json:"health"` // ok | failing | pending | off
	LastOK    *time.Time `json:"last_ok,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	Link      string     `json:"link"`
}

func (s *Server) handleIntegrationsHealth(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	out := []integrationHealth{}
	siems, err := s.db.ListSIEMDestinations(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range siems {
		h := integrationHealth{Area: "siem", Kind: d.Kind, Name: d.Name, Enabled: d.Enabled, Link: "/siem", LastOK: d.LastOKAt}
		switch {
		case !d.Enabled:
			h.Health = "off"
		case d.LastError != "" && (d.LastOKAt == nil || (d.LastErrorAt != nil && d.LastErrorAt.After(*d.LastOKAt))):
			h.Health, h.LastError = "failing", d.LastError
		case d.LastOKAt != nil:
			h.Health = "ok"
		default:
			h.Health = "pending"
		}
		out = append(out, h)
	}
	tickets, err := s.db.ListTicketingDestinations(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range tickets {
		h := integrationHealth{Area: "ticketing", Kind: d.Kind, Name: d.Name, Enabled: d.Enabled, Link: "/ticketing", LastOK: d.LastOKAt}
		switch {
		case !d.Enabled:
			h.Health = "off"
		case d.LastSyncError != "":
			h.Health, h.LastError = "failing", d.LastSyncError
		case d.LastError != "":
			h.Health, h.LastError = "failing", d.LastError
		case d.LastOKAt != nil || d.LastSyncAt != nil:
			h.Health = "ok"
		default:
			h.Health = "pending"
		}
		out = append(out, h)
	}
	tools, err := s.db.ListToolConnections(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, c := range tools {
		h := integrationHealth{Area: "tool", Kind: c.Kind, Name: c.Name, Enabled: c.Enabled, Health: c.Health,
			LastOK: c.LastSuccessAt, LastError: c.LastError, Link: "/integrations/tools"}
		if !c.Enabled {
			h.Health = "off"
		}
		out = append(out, h)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"integrations": out})
}

// handleZabbixItems is the pull half of the Zabbix integration: a Zabbix
// HTTP agent item polls this with an API key and its dependent items pick
// the keys out (deploy/monitoring/zabbix).
func (s *Server) handleZabbixItems(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	items, err := s.toolService().HealthItems(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	flat := make(map[string]string, len(items))
	for _, it := range items {
		flat[it.Key] = it.Value
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"items": flat, "generated_at": time.Now().UTC()})
}
