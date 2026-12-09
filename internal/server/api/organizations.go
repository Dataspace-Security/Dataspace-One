package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// PRD 45, a customer organisation with several workspaces. Each workspace
// stays its own tenant; the organisation only groups them. Anyone in a
// workspace sees its organisation's name and workspace list; figures for a
// workspace are shown only to someone who is a member of it. Only an owner
// changes the grouping, and attaching another workspace needs the same
// person to be its owner too (proven as workspace switching proves it).

type orgWorkspaceJSON struct {
	store.OrgWorkspace
	Current bool `json:"current"`
	// Role is the caller's role there; empty when they are not a member,
	// and then no figures are shown.
	Role          string `json:"role,omitempty"`
	Devices       *int   `json:"devices,omitempty"`
	Reporting     *int   `json:"reporting,omitempty"`
	OpenIncidents *int   `json:"open_incidents,omitempty"`
}

type attachableJSON struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// memberships are the caller's live workspaces by tenant, only the current
// one unless they have proven their email (as switching requires).
func (s *Server) callerMemberships(r *http.Request, p tenancy.Principal) (map[uuid.UUID]store.Membership, error) {
	out := map[uuid.UUID]store.Membership{}
	verified, err := s.verifiedPerson(r.Context(), p)
	if err != nil {
		return nil, err
	}
	ms, err := s.db.ListMemberships(r.Context(), strings.ToLower(p.Email))
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if verified || m.TenantID == p.TenantID {
			out[m.TenantID] = m
		}
	}
	return out, nil
}

func (s *Server) handleGetOrganization(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	mine, err := s.callerMemberships(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	resp := map[string]any{"organization": nil, "workspaces": []orgWorkspaceJSON{}, "can_change": p.Role == "owner" && !p.Partner}
	org, err := s.db.OrganizationOf(r.Context(), p.TenantID)
	if err != nil && !errors.Is(err, store.ErrNoOrganization) {
		s.fail(w, r, err)
		return
	}
	inOrg := map[uuid.UUID]bool{}
	if err == nil {
		resp["organization"] = org
		list, err := s.db.OrganizationWorkspaces(r.Context(), org.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		rows := make([]orgWorkspaceJSON, 0, len(list))
		now := time.Now()
		for _, ws := range list {
			inOrg[ws.TenantID] = true
			row := orgWorkspaceJSON{OrgWorkspace: ws, Current: ws.TenantID == p.TenantID}
			if m, ok := mine[ws.TenantID]; ok {
				row.Role = m.Role
				if c, err := s.db.WorkspaceCounts(r.Context(), ws.TenantID, now); err == nil {
					row.Devices, row.Reporting, row.OpenIncidents = &c.Devices, &c.Reporting, &c.OpenIncidents
				}
			}
			rows = append(rows, row)
		}
		resp["workspaces"] = rows
	}
	// Workspaces the caller owns that could join (they belong to no organisation).
	attachable := []attachableJSON{}
	for id, m := range mine {
		if m.Role != "owner" || inOrg[id] || id == p.TenantID {
			continue
		}
		if _, err := s.db.OrganizationOf(r.Context(), id); errors.Is(err, store.ErrNoOrganization) {
			attachable = append(attachable, attachableJSON{Slug: m.Slug, Name: m.Name})
		}
	}
	resp["attachable"] = attachable
	writeJSON(w, r, http.StatusOK, resp)
}

func (s *Server) orgOwner(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return p, false
	}
	if p.Role != "owner" || p.Partner || p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "only the workspace owner can change its organisation")
		return p, false
	}
	return p, true
}

func (s *Server) handleCreateOrganization(w http.ResponseWriter, r *http.Request) {
	p, ok := s.orgOwner(w, r)
	if !ok {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	org, err := s.db.CreateOrganization(r.Context(), p.TenantID, body.Name, p.Email, time.Now())
	switch {
	case errors.Is(err, store.ErrOrgNameRequired):
		writeError(w, r, http.StatusBadRequest, "an organisation name of 1 to 120 characters is required")
		return
	case errors.Is(err, store.ErrInOrganization):
		writeError(w, r, http.StatusConflict, "this workspace already belongs to an organisation")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "organization.create", "organization", org.ID.String(), map[string]any{"name": org.Name})
	writeJSON(w, r, http.StatusCreated, org)
}

func (s *Server) handleRenameOrganization(w http.ResponseWriter, r *http.Request) {
	p, ok := s.orgOwner(w, r)
	if !ok {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	org, err := s.db.RenameOrganization(r.Context(), p.TenantID, body.Name)
	switch {
	case errors.Is(err, store.ErrOrgNameRequired):
		writeError(w, r, http.StatusBadRequest, "an organisation name of 1 to 120 characters is required")
		return
	case errors.Is(err, store.ErrNoOrganization):
		writeError(w, r, http.StatusNotFound, "this workspace belongs to no organisation")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "organization.rename", "organization", org.ID.String(), map[string]any{"name": org.Name})
	writeJSON(w, r, http.StatusOK, org)
}

// ownedElsewhere is the caller's membership in another workspace by slug,
// only when they are its owner.
func (s *Server) ownedElsewhere(w http.ResponseWriter, r *http.Request, p tenancy.Principal, slug string) (store.Membership, bool) {
	mine, err := s.callerMemberships(r, p)
	if err != nil {
		s.fail(w, r, err)
		return store.Membership{}, false
	}
	for _, m := range mine {
		if m.Slug == slug {
			if m.Role != "owner" {
				writeError(w, r, http.StatusForbidden, "you must own that workspace too")
				return store.Membership{}, false
			}
			return m, true
		}
	}
	writeError(w, r, http.StatusForbidden,
		"you are not the owner of a workspace by that name, or have not proven your email with a code this session")
	return store.Membership{}, false
}

func (s *Server) handleAttachWorkspace(w http.ResponseWriter, r *http.Request) {
	p, ok := s.orgOwner(w, r)
	if !ok {
		return
	}
	var body struct {
		Slug string `json:"slug"`
	}
	if err := decodeJSON(w, r, &body); err != nil || strings.TrimSpace(body.Slug) == "" {
		writeError(w, r, http.StatusBadRequest, "the workspace to add is required")
		return
	}
	org, err := s.db.OrganizationOf(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoOrganization) {
		writeError(w, r, http.StatusConflict, "create an organisation for this workspace first")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	m, ok := s.ownedElsewhere(w, r, p, strings.TrimSpace(body.Slug))
	if !ok {
		return
	}
	if err := s.db.AttachWorkspace(r.Context(), org.ID, m.TenantID); errors.Is(err, store.ErrInOrganization) {
		writeError(w, r, http.StatusConflict, "that workspace already belongs to another organisation")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"organization": org.ID.String(), "name": org.Name, "workspace": m.Slug, "by": p.Email}
	s.auditOn(r, p, "organization.workspace_attach", "tenant", m.TenantID.String(), detail)
	s.auditAsPlatform(r, m.TenantID, "organization.workspace_attach", detail)
	writeJSON(w, r, http.StatusOK, map[string]any{"attached": m.Slug})
}

func (s *Server) handleDetachWorkspace(w http.ResponseWriter, r *http.Request) {
	p, ok := s.orgOwner(w, r)
	if !ok {
		return
	}
	slug := r.PathValue("slug")
	target := p.TenantID
	if cur, err := s.db.GetTenant(r.Context(), p.TenantID); err == nil && cur.Slug != slug {
		m, ok := s.ownedElsewhere(w, r, p, slug)
		if !ok {
			return
		}
		mine, err := s.db.OrganizationOf(r.Context(), p.TenantID)
		theirs, err2 := s.db.OrganizationOf(r.Context(), m.TenantID)
		if err != nil || err2 != nil || mine.ID != theirs.ID {
			writeError(w, r, http.StatusNotFound, "that workspace is not in this organisation")
			return
		}
		target = m.TenantID
	}
	if err := s.db.DetachWorkspace(r.Context(), target); errors.Is(err, store.ErrNoOrganization) {
		writeError(w, r, http.StatusNotFound, "that workspace belongs to no organisation")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"workspace": slug, "by": p.Email}
	s.auditOn(r, p, "organization.workspace_detach", "tenant", target.String(), detail)
	if target != p.TenantID {
		s.auditAsPlatform(r, target, "organization.workspace_detach", detail)
	}
	w.WriteHeader(http.StatusNoContent)
}
