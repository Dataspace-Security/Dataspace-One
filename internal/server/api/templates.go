package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// PRD 45 templates (0412).
//
// Partner side:
//
//	GET    /api/v1/partner/templates                     templates, latest version, adoptions
//	POST   /api/v1/partner/templates                     name a template (partner admin)
//	POST   /api/v1/partner/templates/{id}/versions       publish the next version (partner admin)
//	DELETE /api/v1/partner/templates/{id}                stop offering it (partner admin)
//
// Customer side:
//
//	GET    /api/v1/partner-templates                      offered by linked partners
//	GET    /api/v1/partner-templates/{id}?version=        one version's document
//	POST   /api/v1/partner-templates/{id}/adopt?mode=     plan, or apply (policy.publish)
//	DELETE /api/v1/partner-templates/{id}/adoption        stop following (policies stay)

type templateVersionBody struct {
	Document    policyCode `json:"document"`
	Overridable []string   `json:"overridable"`
	Notes       string     `json:"notes"`
}

// checkTemplateDocument validates a template version without a tenant: the
// shape of every policy (the editor's validation, device-control compiled,
// stage), names unique. References to a customer's own datasets are checked
// when a customer adopts it, against that customer's.
func checkTemplateDocument(doc *policyCode) error {
	if doc.Kind != policyCodeKind {
		return fmt.Errorf("document kind must be %q", policyCodeKind)
	}
	if len(doc.Policies) == 0 || len(doc.Policies) > 500 {
		return errors.New("a template holds 1 to 500 policies")
	}
	seen := map[string]bool{}
	for i := range doc.Policies {
		item := &doc.Policies[i]
		item.Name = strings.TrimSpace(item.Name)
		key := strings.ToLower(item.Name)
		if seen[key] {
			return fmt.Errorf("%q is named twice", item.Name)
		}
		seen[key] = true
		req := policyRequest{Name: item.Name, Severity: item.Severity, EvalOrder: item.EvalOrder,
			Enabled: item.Enabled, Document: item.Document}
		if err := compileDeviceControl(req.Name, &req.Document); err != nil {
			return fmt.Errorf("%s: %v", item.Name, err)
		}
		item.Document = req.Document
		if err := req.validate(); err != nil {
			return fmt.Errorf("%s: %v", item.Name, err)
		}
		if item.Stage != "" && !policy.ValidStage(item.Stage) {
			return fmt.Errorf("%s: stage must be simulate, notify or enforce", item.Name)
		}
	}
	return nil
}

func (s *Server) handlePartnerTemplates(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.partnerStaffOr403(w, r)
	if !ok {
		return
	}
	list, err := s.db.PartnerTemplates(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []store.PartnerTemplate{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"templates": list})
}

func (s *Server) partnerAdminOr403(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, role, ok := s.partnerStaffOr403(w, r)
	if !ok {
		return p, false
	}
	if role != store.PartnerAdmin {
		writeError(w, r, http.StatusForbidden, "only a partner admin manages templates")
		return p, false
	}
	return p, true
}

func (s *Server) handleCreatePartnerTemplate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.partnerAdminOr403(w, r)
	if !ok {
		return
	}
	var in struct{ Kind, Name, Description string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	t, err := s.db.CreateTemplate(r.Context(), p.TenantID, in.Kind, in.Name, in.Description, p.Email, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrTemplateName):
		writeError(w, r, http.StatusConflict, "a template with that name already exists")
		return
	case err != nil && strings.HasPrefix(err.Error(), "store: "):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "store: "))
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.template.create", "partner_template", t.ID.String(), map[string]any{"name": t.Name})
	writeJSON(w, r, http.StatusCreated, t)
}

func (s *Server) handlePublishTemplateVersion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.partnerAdminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed template id")
		return
	}
	kind, err := s.db.PartnerTemplateKind(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrTemplateNotFound) {
		writeError(w, r, http.StatusNotFound, "no such template")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var raw struct {
		Document    json.RawMessage `json:"document"`
		Overridable []string        `json:"overridable"`
		Notes       string          `json:"notes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPolicyCodeBytes)).Decode(&raw); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}
	var in templateVersionBody
	in.Overridable, in.Notes = raw.Overridable, raw.Notes
	var doc []byte
	var count int
	if kind == store.TemplatePlaybooks {
		var pd playbookTemplateDoc
		dec := json.NewDecoder(bytes.NewReader(raw.Document))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&pd); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed playbooks document: "+err.Error())
			return
		}
		if err := checkPlaybookTemplate(&pd); err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		doc, _ = json.Marshal(pd)
		count = len(pd.Playbooks)
	} else {
		dec := json.NewDecoder(bytes.NewReader(raw.Document))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in.Document); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed policies document: "+err.Error())
			return
		}
		if err := checkTemplateDocument(&in.Document); err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		in.Document.ExportedAt = nil
		doc, _ = json.Marshal(in.Document)
		count = len(in.Document.Policies)
	}
	v, err := s.db.PublishTemplateVersion(r.Context(), p.TenantID, id, doc, in.Overridable, in.Notes, p.Email, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrTemplateNotFound):
		writeError(w, r, http.StatusNotFound, "no such template")
		return
	case err != nil && strings.HasPrefix(err.Error(), "store: "):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "store: "))
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.template.publish", "partner_template", id.String(), map[string]any{
		"version": v, "kind": kind, "items": count, "overridable": in.Overridable,
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{"template_id": id, "version": v})
}

func (s *Server) handleArchivePartnerTemplate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.partnerAdminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed template id")
		return
	}
	if err := s.db.ArchiveTemplate(r.Context(), p.TenantID, id, time.Now().UTC()); errors.Is(err, store.ErrTemplateNotFound) {
		writeError(w, r, http.StatusNotFound, "no such template")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.template.archive", "partner_template", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"archived": true})
}

func (s *Server) handleCustomerTemplates(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.CustomerTemplates(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []store.PartnerTemplate{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"templates": list})
}

func (s *Server) handleCustomerTemplateVersion(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed template id")
		return
	}
	version, _ := strconv.Atoi(r.URL.Query().Get("version"))
	v, err := s.db.TemplateVersionFor(r.Context(), tenantID, id, version)
	if errors.Is(err, store.ErrTemplateNotFound) {
		writeError(w, r, http.StatusNotFound, "no such template version")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	adoption, _ := s.adoptionOf(r, tenantID, id)
	writeJSON(w, r, http.StatusOK, map[string]any{"version": v, "adoption": adoption})
}

func (s *Server) adoptionOf(r *http.Request, tenantID, templateID uuid.UUID) (*store.TemplateAdoption, []string) {
	all, err := s.db.Adoptions(r.Context(), tenantID)
	if err != nil {
		return nil, nil
	}
	var mine *store.TemplateAdoption
	var others []string
	for i := range all {
		if all[i].TemplateID == templateID {
			mine = &all[i]
			continue
		}
		others = append(others, all[i].PolicyNames...)
	}
	return mine, others
}

type adoptBody struct {
	Version int `json:"version"`
	// Overrides are per policy name, per field. Absent keeps the
	// customer's earlier overrides (on an upgrade); {} clears them.
	Overrides map[string]map[string]json.RawMessage `json:"overrides"`
	Base      string                                `json:"base,omitempty"`
}

// applyOverride sets one overridable field on a policy item.
func applyOverride(item *policyCodeItem, field string, raw json.RawMessage) error {
	switch field {
	case "enabled":
		return json.Unmarshal(raw, &item.Enabled)
	case "severity":
		return json.Unmarshal(raw, &item.Severity)
	case "eval_order":
		return json.Unmarshal(raw, &item.EvalOrder)
	case "stage":
		return json.Unmarshal(raw, &item.Stage)
	}
	return fmt.Errorf("%q is not a field a template can let you set", field)
}

// handleAdoptTemplate plans or applies a template version as this
// customer's own policies, through the policy import path: the same
// validation and dataset references, and step-up for an apply that weakens a
// policy that is on. A template never takes over a policy the customer wrote
// itself, or one another template manages; a policy a newer version drops is
// left in place, disabled.
func (s *Server) handleAdoptTemplate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "plan"
	}
	if mode != "plan" && mode != "apply" {
		writeError(w, r, http.StatusBadRequest, "mode must be plan or apply")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed template id")
		return
	}
	var in adoptBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	ver, err := s.db.TemplateVersionFor(r.Context(), p.TenantID, id, in.Version)
	if errors.Is(err, store.ErrTemplateNotFound) {
		writeError(w, r, http.StatusNotFound, "no such template version")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if ver.Kind == store.TemplatePlaybooks {
		s.adoptPlaybookTemplate(w, r, mode, id, ver, in)
		return
	}
	var doc policyCode
	if err := json.Unmarshal(ver.Document, &doc); err != nil {
		s.fail(w, r, err)
		return
	}
	prev, otherNames := s.adoptionOf(r, p.TenantID, id)

	names := map[string]int{}
	for i, item := range doc.Policies {
		names[strings.ToLower(item.Name)] = i
	}
	overrides := in.Overrides
	if overrides == nil && prev != nil {
		overrides = prev.Overrides
	}
	kept := map[string]map[string]json.RawMessage{}
	for name, fields := range overrides {
		i, ok := names[strings.ToLower(name)]
		if !ok {
			if in.Overrides != nil {
				writeError(w, r, http.StatusBadRequest, fmt.Sprintf("%q is not a policy in version %d", name, ver.Version))
				return
			}
			continue // an earlier override for a policy this version drops
		}
		for field, raw := range fields {
			if !slices.Contains(ver.Overridable, field) {
				if in.Overrides != nil {
					writeError(w, r, http.StatusBadRequest, fmt.Sprintf("version %d does not let you set %s", ver.Version, field))
					return
				}
				continue
			}
			if err := applyOverride(&doc.Policies[i], field, raw); err != nil {
				writeError(w, r, http.StatusBadRequest, fmt.Sprintf("%s.%s: %v", name, field, err))
				return
			}
			if kept[doc.Policies[i].Name] == nil {
				kept[doc.Policies[i].Name] = map[string]json.RawMessage{}
			}
			kept[doc.Policies[i].Name][field] = raw
		}
	}

	// Policies the template managed that this version drops: kept, disabled.
	managed := map[string]bool{}
	var dropped []string
	if prev != nil {
		current, _, err := s.exportPolicies(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		byName := map[string]policyCodeItem{}
		for _, item := range current.Policies {
			byName[strings.ToLower(item.Name)] = item
		}
		for _, n := range prev.PolicyNames {
			managed[strings.ToLower(n)] = true
			if _, still := names[strings.ToLower(n)]; still {
				continue
			}
			if item, ok := byName[strings.ToLower(n)]; ok {
				item.Enabled = false
				doc.Policies = append(doc.Policies, item)
				dropped = append(dropped, item.Name)
			}
		}
	}

	req := policyImportRequest{policyCode: policyCode{Kind: policyCodeKind, Policies: doc.Policies}, Base: in.Base}
	plan, current, err := s.planPolicies(r.Context(), p.TenantID, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	others := map[string]bool{}
	for _, n := range otherNames {
		others[strings.ToLower(n)] = true
	}
	for i, c := range plan.Changes {
		key := strings.ToLower(c.Name)
		switch {
		case others[key]:
			plan.Changes[i].Error = "another template manages a policy with this name"
		case c.Action != "create" && !managed[key] && current[key].Name != "":
			plan.Changes[i].Error = "you already have a policy with this name; rename yours, or the template cannot manage it"
		}
		if plan.Changes[i].Error != "" {
			plan.Valid = false
		}
	}
	out := map[string]any{"plan": plan, "version": ver.Version, "overrides": kept, "dropped": dropped}
	if mode == "plan" {
		writeJSON(w, r, http.StatusOK, out)
		return
	}
	if in.Base != "" && in.Base != plan.Base {
		writeError(w, r, http.StatusConflict, "your policies changed since this plan was made; plan again")
		return
	}
	if !plan.Valid {
		writeJSON(w, r, http.StatusUnprocessableEntity, out)
		return
	}
	weakens, err := s.importWeakens(r.Context(), p.TenantID, plan, req, current)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(weakens) > 0 && !s.requireStepUp(w, r, p, "policy.template_weaken") {
		return
	}
	if err := s.applyPolicies(r, p, req, plan, current); err != nil {
		s.log.Error("template adoption failed part-way", "err", err)
		writeError(w, r, http.StatusInternalServerError,
			"the adoption stopped part-way: "+err.Error()+". Plan again to see what is left.")
		return
	}
	policyNames := make([]string, 0, len(doc.Policies))
	for _, item := range doc.Policies {
		if !slices.Contains(dropped, item.Name) {
			policyNames = append(policyNames, item.Name)
		}
	}
	if err := s.db.SaveAdoption(r.Context(), p.TenantID, store.TemplateAdoption{
		TemplateID: id, Version: ver.Version, Overrides: kept, PolicyNames: policyNames,
		AdoptedAt: time.Now().UTC(), AdoptedBy: p.Email,
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	plan.Applied = true
	detail := map[string]any{"template": id.String(), "version": ver.Version, "summary": plan.Summary, "dropped": dropped}
	if len(weakens) > 0 {
		detail["weakens"] = weakens
	}
	s.audit(r, p, "policy.template_adopt", p.TenantID.String(), detail)
	out["plan"] = plan
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleStopFollowingTemplate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed template id")
		return
	}
	if err := s.db.DeleteAdoption(r.Context(), p.TenantID, id); errors.Is(err, store.ErrTemplateNotFound) {
		writeError(w, r, http.StatusNotFound, "you do not follow that template")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, p, "policy.template_unfollow", p.TenantID.String(), map[string]any{"template": id.String()})
	writeJSON(w, r, http.StatusOK, map[string]any{"following": false})
}
