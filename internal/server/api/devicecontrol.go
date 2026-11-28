package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Device-control rules are ordinary policies (internal/policy/devicecontrol.go
// says why), created, edited, staged, enabled and deleted through the policy
// endpoints like any other. A policy document carrying device_control is
// compiled here, on every path that accepts a document, so its match and
// action are always the ones the rule describes -- an author cannot send a
// device_control form beside a hand-written match that says something else.
//
// What device control adds is a list of its own and an order: the first
// device-control rule that matches a device decides for it, so the order is
// part of what the rules mean and an administrator sets it here.

// compileDeviceControl rewrites doc's match and action from its device_control
// rule, keeping any exceptions. A document without one is left alone.
func compileDeviceControl(name string, doc *policy.PolicyDocument) error {
	if doc.DeviceControl == nil {
		return nil
	}
	compiled, err := doc.DeviceControl.Compile(strings.TrimSpace(name))
	if err != nil {
		return err
	}
	compiled.Exceptions = doc.Exceptions
	*doc = compiled
	return nil
}

// deviceGroupsResolve refuses a rule scoped to a device group this tenant
// does not have: expanded at compile time, it would match no device, and an
// allow or block that applies to nobody looks enabled and does nothing.
//
// The same for a rule scoped to one computer: a device id that is not one of
// this tenant's devices (another workspace's, or one since removed) would
// apply to no device. Only UUID-shaped ids are checked; the device ids an
// endpoint reports are UUIDs, and anything else already matches nothing.
func (s *Server) deviceGroupsResolve(ctx context.Context, tenantID uuid.UUID, doc policy.PolicyDocument) error {
	if err := s.devicesResolve(ctx, tenantID, doc.Match); err != nil {
		return err
	}
	refs := policy.ReferencedDeviceGroups(policy.Policy{Match: doc.Match, Exceptions: doc.Exceptions})
	if len(refs) == 0 {
		return nil
	}
	have, err := s.db.ExistingDeviceGroups(ctx, tenantID, refs)
	if err != nil {
		return fmt.Errorf("list device groups: %w", err)
	}
	for _, g := range refs {
		if !have[g] {
			return unresolvedReference{fmt.Sprintf("device.groups: %q is not a device group in this "+
				"workspace, so the rule would apply to no device; create the group under Devices first", g)}
		}
	}
	return nil
}

// devicesResolve is deviceGroupsResolve's check for device ids.
func (s *Server) devicesResolve(ctx context.Context, tenantID uuid.UUID, match policy.Condition) error {
	var ids []string
	for _, id := range policy.ReferencedDeviceIDs(match) {
		if _, err := uuid.Parse(id); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	have, err := s.db.ExistingDevices(ctx, tenantID, ids)
	if err != nil {
		return fmt.Errorf("list devices: %w", err)
	}
	for _, id := range ids {
		if !have[strings.ToLower(id)] {
			return unresolvedReference{fmt.Sprintf("device: %q is not a device in this workspace, "+
				"so the rule would apply to no device", id)}
		}
	}
	return nil
}

// handleListDeviceControlRules lists the device-control rules in the order
// they are evaluated. Readable by anyone who can read the policies.
//
// GET /api/v1/device-control/rules
func (s *Server) handleListDeviceControlRules(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rules, err := s.db.ListDeviceControlRules(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rules == nil {
		rules = []store.DeviceControlRule{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"rules": rules})
}

// Device-control rules are ordered from deviceControlBase in steps, so other
// policies' orders (which only break ties among them) are left as they were.
const (
	deviceControlBase = 1000
	deviceControlStep = 10
	maxDeviceRules    = 500
)

// handleReorderDeviceControlRules sets the order of the device-control rules.
// The body lists every rule to reorder, first to last; each must be one of
// this tenant's device-control rules. Like renaming a policy it writes no new
// version, but it changes what the fleet enforces from the next publish, so
// it needs policy.publish and it is audited.
//
// POST /api/v1/device-control/order  {"policy_ids": ["...", "..."]}
func (s *Server) handleReorderDeviceControlRules(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req struct {
		PolicyIDs []string `json:"policy_ids"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.PolicyIDs) == 0 {
		writeError(w, r, http.StatusBadRequest, "policy_ids is required")
		return
	}
	if len(req.PolicyIDs) > maxDeviceRules {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("at most %d rules", maxDeviceRules))
		return
	}
	ids := make([]uuid.UUID, 0, len(req.PolicyIDs))
	seen := map[uuid.UUID]bool{}
	for _, raw := range req.PolicyIDs {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed policy id")
			return
		}
		if seen[id] {
			writeError(w, r, http.StatusBadRequest, "a rule is listed twice")
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}

	err := s.db.ReorderDeviceControlRules(r.Context(), p.TenantID, ids, deviceControlBase, deviceControlStep)
	if errors.Is(err, store.ErrNotDeviceControl) {
		// Another tenant's policy reads the same as no policy at all.
		writeError(w, r, http.StatusNotFound, "every id must be one of this workspace's device-control rules")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	order := make([]string, len(ids))
	for i, id := range ids {
		order[i] = id.String()
	}
	s.auditOn(r, p, "device_control.reorder", "policy", p.TenantID.String(), map[string]any{"order": order})
	writeJSON(w, r, http.StatusOK, map[string]any{"policy_ids": order})
}
