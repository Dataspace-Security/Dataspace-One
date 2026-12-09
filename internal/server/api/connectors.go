package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/connectors"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Cloud and database connectors (PRD 2.7 Cloud/SaaS DLP, PRD 1.1):
//
//	GET    /api/v1/connectors                        list (no credentials, ever)
//	POST   /api/v1/connectors                        add {kind, name, config, secret, ...}
//	PUT    /api/v1/connectors/{id}                   change settings; blank secret keeps the stored one
//	DELETE /api/v1/connectors/{id}                   remove, with its findings
//	POST   /api/v1/connectors/{id}/test              check the credential and scope now
//	POST   /api/v1/connectors/{id}/sync              make it due; the worker syncs it
//	GET    /api/v1/connectors/{id}/actions           its remediation history
//	GET    /api/v1/connectors/findings               findings with exposure, stale, duplicates
//	POST   /api/v1/connectors/findings/{id}/actions  remediate one finding {action, confirm}
//
// Configuration and remediation are Owner/Admin. The credential is
// write-only: sealed on arrival and never returned. Adding, changing and
// removing a connector are integration changes, so a workspace that asks
// for two people on those gets them here too -- including turning the
// remediate switch on, the setting that lets the server write to the
// tenant's cloud.

type connectorBody struct {
	Kind            string            `json:"kind"`
	Name            string            `json:"name"`
	Config          connectors.Config `json:"config"`
	Secret          string            `json:"secret"`
	Enabled         *bool             `json:"enabled"`
	Remediate       bool              `json:"remediate"`
	IntervalMinutes int               `json:"interval_minutes"`
	StaleDays       int               `json:"stale_days"`
}

// maxConnectorSecret bounds a credential: a Box config JSON or a Google key
// is a few kilobytes.
const maxConnectorSecret = 32 << 10

func validKind(k string) bool {
	for _, x := range connectors.Kinds {
		if k == x {
			return true
		}
	}
	return false
}

// check validates the body for kind and fills defaults.
func (b *connectorBody) check(kind string) string {
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 80 {
		return "a name of 1-80 characters is required"
	}
	if b.IntervalMinutes == 0 {
		b.IntervalMinutes = 360
	}
	if b.IntervalMinutes < 15 || b.IntervalMinutes > 10080 {
		return "interval_minutes must be 15-10080"
	}
	if b.StaleDays == 0 {
		b.StaleDays = 365
	}
	if b.StaleDays < 30 || b.StaleDays > 3650 {
		return "stale_days must be 30-3650"
	}
	if len(b.Secret) > maxConnectorSecret {
		return "the credential is too large"
	}
	if err := b.Config.Validate(kind); err != nil {
		return strings.TrimPrefix(err.Error(), "connectors: ")
	}
	isDB := kind == connectors.KindPostgres || kind == connectors.KindMySQL || kind == connectors.KindSQLServer
	if isDB && b.Remediate {
		return "a database connector is monitor-only"
	}
	return ""
}

func (s *Server) connectorID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no such connector")
		return uuid.Nil, false
	}
	return id, true
}

func (s *Server) handleListConnectors(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	list, err := s.db.ListConnectors(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []store.Connector{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"connectors": list,
		// Said by the server, not only by the console, so any client shows it.
		"note": "Cloud control is after the fact, not inline: files are inspected after they are written or shared, and a remediation happens after the exposure it removes.",
	})
}

func (s *Server) handleCreateConnector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "connector.create", nil, nil, "add a cloud or database connector") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in connectorBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !validKind(in.Kind) {
		writeError(w, r, http.StatusBadRequest, "unknown connector kind")
		return
	}
	if msg := in.check(in.Kind); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	if strings.TrimSpace(in.Secret) == "" {
		writeError(w, r, http.StatusBadRequest, "a credential is required")
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(strings.TrimSpace(in.Secret)))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cfg, _ := json.Marshal(in.Config)
	enabled := in.Enabled == nil || *in.Enabled
	by := p.UserID
	c, err := s.db.CreateConnector(r.Context(), store.Connector{TenantID: p.TenantID, Kind: in.Kind, Name: in.Name,
		Config: cfg, SecretSealed: sealed, Enabled: enabled, Remediate: in.Remediate,
		IntervalMinutes: in.IntervalMinutes, StaleDays: in.StaleDays}, &by)
	if errors.Is(err, store.ErrConnectorNameTaken) {
		writeError(w, r, http.StatusConflict, "a connector with that name exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "connector.created", "connector", c.ID.String(), map[string]any{
		"kind": c.Kind, "name": c.Name, "remediate": c.Remediate, "config": in.Config,
	})
	writeJSON(w, r, http.StatusCreated, c)
}

func (s *Server) handleUpdateConnector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.connectorID(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "connector.update",
		map[string]string{"id": id.String()}, nil, "change a cloud or database connector") {
		return
	}
	cur, err := s.db.GetConnector(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNoConnector) {
		writeError(w, r, http.StatusNotFound, "no such connector")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in connectorBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if msg := in.check(cur.Kind); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	var sealed []byte
	if secret := strings.TrimSpace(in.Secret); secret != "" {
		if s.sealer == nil {
			writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
			return
		}
		if sealed, err = s.sealer.Seal(r.Context(), []byte(secret)); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	cfg, _ := json.Marshal(in.Config)
	enabled := in.Enabled == nil || *in.Enabled
	c, err := s.db.UpdateConnector(r.Context(), p.TenantID, id, store.ConnectorUpdate{Name: in.Name, Config: cfg,
		SecretSealed: sealed, Enabled: enabled, Remediate: in.Remediate, IntervalMinutes: in.IntervalMinutes,
		StaleDays: in.StaleDays})
	switch {
	case errors.Is(err, store.ErrNoConnector):
		writeError(w, r, http.StatusNotFound, "no such connector")
		return
	case errors.Is(err, store.ErrConnectorNameTaken):
		writeError(w, r, http.StatusConflict, "a connector with that name exists")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"name": c.Name, "enabled": c.Enabled, "remediate": c.Remediate,
		"credential_replaced": sealed != nil, "config": in.Config}
	if cur.Remediate != c.Remediate {
		// The switch that lets the server write to the tenant's cloud gets
		// its own line in the log, not only a field in an edit.
		s.auditOn(r, p, map[bool]string{true: "connector.remediation_enabled", false: "connector.remediation_disabled"}[c.Remediate],
			"connector", c.ID.String(), map[string]any{"name": c.Name, "kind": c.Kind})
	}
	s.auditOn(r, p, "connector.updated", "connector", c.ID.String(), detail)
	writeJSON(w, r, http.StatusOK, c)
}

func (s *Server) handleDeleteConnector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.connectorID(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "connector.delete",
		map[string]string{"id": id.String()}, nil, "remove a cloud or database connector") {
		return
	}
	c, err := s.db.GetConnector(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNoConnector) {
		writeError(w, r, http.StatusNotFound, "no such connector")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.DeleteConnector(r.Context(), p.TenantID, id); err != nil && !errors.Is(err, store.ErrNoConnector) {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "connector.deleted", "connector", id.String(), map[string]any{"name": c.Name, "kind": c.Kind})
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleTestConnector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.connectorID(w, r)
	if !ok {
		return
	}
	c, err := s.db.GetConnector(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNoConnector) {
		writeError(w, r, http.StatusNotFound, "no such connector")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	err = s.connectors.Test(ctx, c)
	result := map[string]any{"ok": err == nil}
	if err != nil {
		result["error"] = connectors.PublicError(err)
	}
	s.auditOn(r, p, "connector.tested", "connector", id.String(), result)
	writeJSON(w, r, http.StatusOK, result)
}

func (s *Server) handleSyncConnector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.connectorID(w, r)
	if !ok {
		return
	}
	if err := s.db.RequestConnectorSync(r.Context(), p.TenantID, id); errors.Is(err, store.ErrNoConnector) {
		writeError(w, r, http.StatusNotFound, "no such connector")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "connector.sync_requested", "connector", id.String(), nil)
	writeJSON(w, r, http.StatusAccepted, map[string]any{"queued": true})
}

func (s *Server) handleConnectorActions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.connectorID(w, r)
	if !ok {
		return
	}
	acts, err := s.db.ListConnectorActions(r.Context(), p.TenantID, id, 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if acts == nil {
		acts = []store.ConnectorAction{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"actions": acts})
}

// handleConnectorFindings is readable by every role that reads the
// inventory: what is exposed is the same kind of fact as what is on a disk.
func (s *Server) handleConnectorFindings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	q := r.URL.Query()
	f := store.ConnectorFindingFilter{Exposure: q.Get("exposure"), Label: q.Get("label"),
		StaleOnly: q.Get("stale") == "true", DuplicateOnly: q.Get("duplicate") == "true"}
	switch f.Exposure {
	case "", connectors.ExposurePrivate, connectors.ExposureInternal, connectors.ExposureExternal, connectors.ExposurePublic:
	default:
		writeError(w, r, http.StatusBadRequest, "exposure must be private, internal, external or public")
		return
	}
	if raw := q.Get("connector_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed connector id")
			return
		}
		f.ConnectorID = &id
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil {
		f.Limit = n
	}
	out, err := s.db.ListConnectorFindings(r.Context(), tenantID, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out == nil {
		out = []store.ConnectorFinding{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"findings": out})
}

func (s *Server) handleConnectorRemediate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no such finding")
		return
	}
	var in struct {
		Action string `json:"action"`
		// Confirm must be true: the console asks first, and a client that
		// did not is refused rather than trusted.
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !connectors.ValidAction(in.Action) {
		writeError(w, r, http.StatusBadRequest, "action must be remove_public_link, restrict_external, apply_label or notify_owner")
		return
	}
	if !in.Confirm {
		writeError(w, r, http.StatusBadRequest, "confirm the action")
		return
	}
	f, err := s.db.ConnectorFindingByID(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNoConnectorFinding) {
		writeError(w, r, http.StatusNotFound, "no such finding")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.db.GetConnector(r.Context(), p.TenantID, f.ConnectorID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := p.UserID
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	rec, err := s.connectors.Remediate(ctx, c, f, in.Action, connectors.Actor{ID: &by, Email: p.Email})
	switch {
	case errors.Is(err, connectors.ErrMonitorOnly):
		writeError(w, r, http.StatusConflict, connectors.PublicError(err))
		return
	case err != nil:
		writeError(w, r, http.StatusBadGateway, connectors.PublicError(err))
		return
	}
	writeJSON(w, r, http.StatusOK, rec)
}
