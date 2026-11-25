package api

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// IT operations, consent first (Phase 8): the capability switches under
// Settings, Security controls, and the guard every Phase 8 feature uses.
//
//	GET  /api/v1/security/capabilities          every switch, and which rights the caller holds (any member)
//	PUT  /api/v1/security/capabilities/{name}   switch one on or off, or change its options (owner, step-up)
//
// Isolation, file retrieval and FIM are in itops_isolation.go,
// itops_retrieval.go and itops_fim.go. Remote connect and script execution
// are other features; they guard their handlers with requireCapability.

// setupITOps wires the IT-operations service: the one main.go passes (shared
// with the agent listener), or one built from what this server already has.
func (s *Server) setupITOps(svc *itops.Service) {
	s.itops = svc
	if s.itops == nil && s.sealer != nil && s.bundles != nil {
		s.itops = itops.New(s.db, s.sealer, s.bundles, s.notify, s.log)
	}
}

func (s *Server) itopsRoutes() {
	s.mux.Handle("GET /api/v1/security/capabilities", s.authenticated(s.handleListCapabilities))
	s.mux.Handle("PUT /api/v1/security/capabilities/{name}", s.authenticated(s.handleSetCapability))

	s.mux.Handle("GET /api/v1/devices/{id}/isolation", s.authenticated(s.handleDeviceIsolation))
	s.mux.Handle("POST /api/v1/devices/{id}/isolation", s.authenticated(s.handleIsolateDevice))
	s.mux.Handle("POST /api/v1/devices/{id}/isolation/release", s.authenticated(s.handleReleaseDevice))
	s.mux.Handle("POST /api/v1/devices/{id}/isolation/release-code", s.authenticated(s.handleIsolationReleaseCode))

	s.mux.Handle("GET /api/v1/incidents/{id}/retrievals", s.authenticated(s.handleListRetrievals))
	s.mux.Handle("POST /api/v1/incidents/{id}/retrievals", s.authenticated(s.handleRequestRetrieval))
	s.mux.Handle("GET /api/v1/retrievals/{id}/content", s.authenticated(s.handleRetrievalContent))

	s.mux.Handle("GET /api/v1/fim/summary", s.authenticated(s.handleFIMSummary))
}

// errCapabilityOff is the code the console reads to point at Security controls.
const errCapabilityOff = "capability_off"

// requireCapability is the guard for every IT-operations act: the RBAC
// permission for the act first (deny by default, a refusal audited, exactly
// as require), then the tenant's switch for the capability. A switched-off
// capability answers 409 capability_off, naming it, so the console can say
// that only the owner turns it on and where.
//
// The remote-connect and script workstreams call this with their own
// permission and protocol.CapabilityRemoteConnect or
// protocol.CapabilityScriptExecution.
func (s *Server) requireCapability(w http.ResponseWriter, r *http.Request, perm rbac.Permission, capability string) (tenancy.Principal, store.TenantCapability, bool) {
	p, ok := s.require(w, r, perm)
	if !ok {
		return tenancy.Principal{}, store.TenantCapability{}, false
	}
	c, err := s.db.GetTenantCapability(r.Context(), p.TenantID, capability)
	if err != nil {
		s.fail(w, r, err)
		return tenancy.Principal{}, store.TenantCapability{}, false
	}
	if !c.Enabled {
		info, _ := itops.Lookup(capability)
		writeErrorCode(w, r, http.StatusConflict, errCapabilityOff,
			info.Label+" is switched off for this workspace. The owner can switch it on under Settings, Security controls.",
			map[string]any{"capability": capability})
		return tenancy.Principal{}, store.TenantCapability{}, false
	}
	return p, c, true
}

// capabilityEnabled reports whether a tenant has a capability on.
func (s *Server) capabilityEnabled(ctx context.Context, tenantID uuid.UUID, capability string) (bool, error) {
	c, err := s.db.GetTenantCapability(ctx, tenantID, capability)
	return c.Enabled, err
}

type capabilityJSON struct {
	Name           string          `json:"name"`
	Label          string          `json:"label"`
	Description    string          `json:"description"`
	Enabled        bool            `json:"enabled"`
	ChangedAt      any             `json:"changed_at,omitempty"`
	ChangedByEmail string          `json:"changed_by_email,omitempty"`
	Options        json.RawMessage `json:"options"`
	Permissions    []string        `json:"permissions"`
	Held           []string        `json:"held"`
}

func toCapabilityJSON(info itops.Info, c store.TenantCapability, set rbac.Set) capabilityJSON {
	opts, err := itops.Normalize(info.Name, c.Options)
	if err != nil {
		opts = itops.Defaults(info.Name)
	}
	out := capabilityJSON{
		Name: info.Name, Label: info.Label, Description: info.Description,
		Enabled: c.Enabled, ChangedByEmail: c.ChangedByEmail, Options: opts,
		Permissions: []string{}, Held: []string{},
	}
	if c.ChangedAt != nil {
		out.ChangedAt = c.ChangedAt
	}
	for _, p := range info.Permissions {
		out.Permissions = append(out.Permissions, string(p))
		if set.Has(p) {
			out.Held = append(out.Held, string(p))
		}
	}
	return out
}

// canChangeCapabilities is the owner, signed in as a person: a service
// account has no second factor to prove and no business switching these.
func canChangeCapabilities(p tenancy.Principal) bool {
	return p.Role == "owner" && p.ServiceAccountTokenID == uuid.Nil
}

func (s *Server) handleListCapabilities(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	stored, err := s.db.TenantCapabilities(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]capabilityJSON, 0, len(itops.Catalogue))
	for _, info := range itops.Catalogue {
		c, ok := stored[info.Name]
		if !ok {
			c = store.TenantCapability{Name: info.Name}
		}
		out = append(out, toCapabilityJSON(info, c, set))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"can_change": canChangeCapabilities(p), "capabilities": out,
	})
}

type setCapabilityRequest struct {
	Enabled *bool           `json:"enabled"`
	Options json.RawMessage `json:"options"`
}

func (s *Server) handleSetCapability(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	name := r.PathValue("name")
	info, known := itops.Lookup(name)
	if !canChangeCapabilities(p) {
		s.auditOn(r, p, "authz.denied", "capability", name, map[string]any{"permission": "owner"})
		writeError(w, r, http.StatusForbidden, "only the workspace owner can switch this capability")
		return
	}
	if !known {
		writeError(w, r, http.StatusNotFound, "no such capability")
		return
	}
	var req setCapabilityRequest
	if err := decodeJSON(w, r, &req); err != nil || req.Enabled == nil {
		writeError(w, r, http.StatusBadRequest, "enabled is required")
		return
	}
	current, err := s.db.GetTenantCapability(r.Context(), p.TenantID, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	raw := req.Options
	if len(raw) == 0 || string(raw) == "null" {
		raw = current.Options
	}
	opts, err := itops.Normalize(name, raw)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	action := "capability.options"
	switch {
	case *req.Enabled && !current.Enabled:
		action = "capability.enable"
	case !*req.Enabled && current.Enabled:
		action = "capability.disable"
	}
	if !s.requireStepUp(w, r, p, action) {
		return
	}
	saved, err := s.db.SetTenantCapability(r.Context(), p.TenantID, name, *req.Enabled, opts, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, action, "capability", name, map[string]any{
		"enabled": *req.Enabled, "options": json.RawMessage(opts),
	})
	if action == "capability.disable" && name == protocol.CapabilityDeviceIsolation {
		// Switching isolation off lets every isolated device back on: the
		// ops document stops carrying the order, and the record says so now
		// rather than whenever each device next reports.
		s.releaseAllIsolations(r, p)
	}
	if action == "capability.disable" && name == protocol.CapabilityRemoteConnect && s.remote != nil {
		// Switching remote connect off ends every session in flight, as
		// switching its settings off does; devices refuse new ones from
		// their next ops document, and the server already does.
		if err := s.remote.CapabilitySwitchedOff(r.Context(), p.TenantID, remoteActor(r, p)); err != nil {
			s.log.Error("end remote sessions after the capability was switched off", "err", err)
		}
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, toCapabilityJSON(info, saved, set))
}
