package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/dyngroups"
	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Device groups scope an enrollment token, and a policy bundle, to less than
// the whole fleet -- "publish this policy to the branch laptops only". Both
// of those already accept a device_group_id (createTokenRequest,
// publishRequest); what was missing was any way to make a group to name, so
// the capability was built end to end and unreachable.

const deviceGroupNameMax = 100

type createDeviceGroupRequest struct {
	Name string `json:"name"`
	// Kind is static (the default) or dynamic (0571), which needs a Rule
	// (dyngroups.Rule) and may set a Priority (1 to 10000, lower first).
	Kind     string          `json:"kind"`
	Rule     json.RawMessage `json:"rule"`
	Priority int             `json:"priority"`
}

// handleListDeviceGroups returns the tenant's device groups.
//
// Not admin-gated: choosing a group when creating an enrollment token or
// publishing a bundle is exactly the read this feeds, and neither of those
// forms is itself readable by anything but an admin, so nothing is exposed
// here that the two write paths do not already gate.
func (s *Server) handleListDeviceGroups(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	groups, err := s.db.ListDeviceGroups(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	own, err := s.db.GroupBundleVersions(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]deviceGroupView, 0, len(groups))
	for _, g := range groups {
		v := deviceGroupView{DeviceGroup: g}
		if version, ok := own[g.ID]; ok {
			v.OwnBundleVersion = &version
		}
		out = append(out, v)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"groups": out})
}

// deviceGroupView is a group as the console lists it.
type deviceGroupView struct {
	store.DeviceGroup
	// OwnBundleVersion is the newest bundle published to this group alone.
	// Set, the group's devices run that bundle and a tenant-wide publish does
	// not reach them; absent, they run the tenant-wide bundle.
	OwnBundleVersion *int64 `json:"own_bundle_version,omitempty"`
}

// handleCreateDeviceGroup makes a new, empty device group.
//
// Admin-only: a group is what an enrollment token or a bundle publish scopes
// to, so creating one is provisioning infrastructure, the same class of
// action as minting an enrollment token.
func (s *Server) handleCreateDeviceGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req createDeviceGroupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, r, http.StatusBadRequest, "a name is required")
		return
	}
	if len(name) > deviceGroupNameMax {
		writeError(w, r, http.StatusBadRequest, "the name is too long")
		return
	}

	var group store.DeviceGroup
	var err error
	switch req.Kind {
	case "", store.GroupStatic:
		group, err = s.db.CreateDeviceGroup(r.Context(), p.TenantID, name)
	case store.GroupDynamic:
		rule, priority, why := dynamicRuleOf(req.Rule, req.Priority)
		if why != "" {
			writeError(w, r, http.StatusBadRequest, why)
			return
		}
		group, err = s.db.CreateDynamicGroup(r.Context(), p.TenantID, name, rule, priority)
	default:
		writeError(w, r, http.StatusBadRequest, "kind must be static or dynamic")
		return
	}
	if errors.Is(err, store.ErrDeviceGroupExists) {
		writeError(w, r, http.StatusConflict, "a device group with that name already exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	details := map[string]any{"name": group.Name, "kind": group.Kind}
	if group.Kind == store.GroupDynamic {
		details["rule"], details["priority"] = group.Rule, group.Priority
		if moves, err := s.db.EvaluateDynamicGroups(r.Context(), p.TenantID, nil, time.Now().UTC()); err != nil {
			s.log.Warn("evaluate dynamic groups", "err", err)
		} else {
			details["devices_moved"] = len(moves)
		}
	}
	s.auditOn(r, p, "device_group.create", "device_group", group.ID.String(), details)
	writeJSON(w, r, http.StatusCreated, group)
}

// dynamicRuleOf validates a rule and a priority, returning the rule as it
// is stored (normalised JSON).
func dynamicRuleOf(raw json.RawMessage, priority int) ([]byte, int, string) {
	if len(raw) == 0 {
		return nil, 0, "a dynamic group needs a rule"
	}
	rule, err := dyngroups.Parse(raw)
	if err != nil {
		return nil, 0, err.Error()
	}
	if priority == 0 {
		priority = 100
	}
	if priority < 1 || priority > 10000 {
		return nil, 0, "priority must be between 1 and 10000"
	}
	b, _ := json.Marshal(rule)
	return b, priority, ""
}

type groupRuleRequest struct {
	Rule     json.RawMessage `json:"rule"`
	Priority int             `json:"priority"`
}

// handleUpdateGroupRule replaces a dynamic group's rule and re-evaluates
// the fleet at once. Admin-only, like creating a group: a rule moves
// devices between policy bundles.
func (s *Server) handleUpdateGroupRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed group id")
		return
	}
	var req groupRuleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rule, priority, why := dynamicRuleOf(req.Rule, req.Priority)
	if why != "" {
		writeError(w, r, http.StatusBadRequest, why)
		return
	}
	g, err := s.db.UpdateGroupRule(r.Context(), p.TenantID, id, rule, priority)
	switch {
	case errors.Is(err, store.ErrDeviceGroupNotFound):
		writeError(w, r, http.StatusNotFound, "no such device group")
		return
	case errors.Is(err, store.ErrGroupNotDynamic):
		writeError(w, r, http.StatusConflict, "a static group has no rule")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	moves, err := s.db.EvaluateDynamicGroups(r.Context(), p.TenantID, nil, time.Now().UTC())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "device_group.rule_update", "device_group", g.ID.String(),
		map[string]any{"name": g.Name, "rule": g.Rule, "priority": g.Priority, "devices_moved": len(moves)})
	writeJSON(w, r, http.StatusOK, map[string]any{"group": g, "devices_moved": len(moves)})
}

// handlePreviewGroupRule answers "how many devices would this rule
// select?" without saving anything: the rule builder's live count.
func (s *Server) handlePreviewGroupRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req groupRuleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rule, err := dyngroups.Parse(req.Rule)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.db.PreviewGroupRule(r.Context(), p.TenantID, rule, time.Now().UTC())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// handleEvaluateGroups re-evaluates every dynamic group now (they are also
// re-evaluated every few minutes and when a device's facts change).
func (s *Server) handleEvaluateGroups(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	moves, err := s.db.EvaluateDynamicGroups(r.Context(), p.TenantID, nil, time.Now().UTC())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(moves) > 0 {
		s.auditOn(r, p, "device_group.evaluate", "device_group", "", map[string]any{"devices_moved": len(moves)})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"devices_moved": len(moves)})
}

// handleGroupFields lists what a rule may name, for the rule builder.
func (s *Server) handleGroupFields(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminOr403(w, r); !ok {
		return
	}
	type field struct {
		Name  string `json:"name"`
		Label string `json:"label"`
	}
	out := make([]field, 0, len(dyngroups.Fields))
	for name, f := range dyngroups.Fields {
		out = append(out, field{Name: name, Label: f.Label})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	writeJSON(w, r, http.StatusOK, map[string]any{"fields": out})
}

type renameDeviceGroupRequest struct {
	Name string `json:"name"`
}

// handleRenameDeviceGroup renames a group. Admin-only, like creating one.
// Everything that names a group does so by id, so a rename changes no
// scope.
func (s *Server) handleRenameDeviceGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed group id")
		return
	}
	var req renameDeviceGroupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, r, http.StatusBadRequest, "a name is required")
		return
	}
	if len(name) > deviceGroupNameMax {
		writeError(w, r, http.StatusBadRequest, "the name is too long")
		return
	}
	before, g, err := s.db.RenameDeviceGroup(r.Context(), p.TenantID, id, name)
	switch {
	case errors.Is(err, store.ErrDeviceGroupNotFound):
		writeError(w, r, http.StatusNotFound, "no such device group")
		return
	case errors.Is(err, store.ErrDeviceGroupExists):
		writeError(w, r, http.StatusConflict, "a device group with that name already exists")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	if before != g.Name {
		s.auditOn(r, p, "device_group.rename", "device_group", g.ID.String(),
			map[string]any{"before": before, "after": g.Name})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"group": g})
}

// handleDeleteDeviceGroup deletes a group nothing else names. Its devices
// become ungrouped and run the tenant-wide bundle. A group a policy, a
// watched path, a baseline, a playbook, a maintenance window, a watchlist
// entry or a live enrollment token still names is refused with 409 and a
// list of those, so deleting it never silently changes what they apply to.
func (s *Server) handleDeleteDeviceGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed group id")
		return
	}
	g, err := s.db.DeleteDeviceGroup(r.Context(), p.TenantID, id)
	var inUse *store.DeviceGroupInUseError
	switch {
	case errors.Is(err, store.ErrDeviceGroupNotFound):
		writeError(w, r, http.StatusNotFound, "no such device group")
		return
	case errors.As(err, &inUse):
		writeError(w, r, http.StatusConflict, "this group is still used by "+strings.Join(inUse.Uses, "; ")+
			". Remove the group from each of them first.")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "device_group.delete", "device_group", g.ID.String(),
		map[string]any{"name": g.Name, "kind": g.Kind, "devices_ungrouped": g.Members})
	w.WriteHeader(http.StatusNoContent)
}
