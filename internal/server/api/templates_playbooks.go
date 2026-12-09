package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/automation"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Workflow (playbook) templates (0416).
//
// A playbook names things in its tenant by id -- a notification route, a
// webhook endpoint, a member, a policy -- and ids mean nothing in another
// workspace. A playbook template names them by what carries across:
//
//   - a notification route by its kind ("slack", "teams", "email",
//     "pagerduty", "sms", "webhook"), resolved to the customer's oldest route
//     of that kind;
//   - a ticketing destination by name, as playbooks already do;
//   - a policy by name.
//
// Webhook-endpoint and assign steps are not allowed: the first is a URL of
// the customer's, the second a person in it.

const playbookTemplateKind = "dssone.playbooks/v1"

type playbookTemplateStep struct {
	Type        string `json:"type"`
	RouteKind   string `json:"route_kind,omitempty"`
	Destination string `json:"destination,omitempty"`
	Tag         string `json:"tag,omitempty"`
}

type playbookTemplateItem struct {
	Name        string                 `json:"name"`
	Enabled     bool                   `json:"enabled"`
	Triggers    []string               `json:"triggers"`
	MinSeverity string                 `json:"min_severity,omitempty"`
	MinRisk     *int                   `json:"min_risk,omitempty"`
	Channels    []string               `json:"channels,omitempty"`
	PolicyNames []string               `json:"policy_names,omitempty"`
	SLABreached bool                   `json:"sla_breached,omitempty"`
	Steps       []playbookTemplateStep `json:"steps"`
}

type playbookTemplateDoc struct {
	Kind      string                 `json:"kind"`
	Playbooks []playbookTemplateItem `json:"playbooks"`
}

var routeKinds = []string{"slack", "teams", "email", "webhook", "pagerduty", "sms"}

// checkPlaybookTemplate validates a playbook template version on its own:
// the shape of every playbook and step. What the names resolve to is
// checked per customer at adoption.
func checkPlaybookTemplate(doc *playbookTemplateDoc) error {
	if doc.Kind != playbookTemplateKind {
		return fmt.Errorf("document kind must be %q", playbookTemplateKind)
	}
	if len(doc.Playbooks) == 0 || len(doc.Playbooks) > 100 {
		return errors.New("a template holds 1 to 100 playbooks")
	}
	seen := map[string]bool{}
	for i := range doc.Playbooks {
		pb := &doc.Playbooks[i]
		pb.Name = strings.TrimSpace(pb.Name)
		if n := utf8.RuneCountInString(pb.Name); n < 1 || n > 100 {
			return errors.New("every playbook needs a name of 1-100 characters")
		}
		key := strings.ToLower(pb.Name)
		if seen[key] {
			return fmt.Errorf("%q is named twice", pb.Name)
		}
		seen[key] = true
		if len(pb.Triggers) == 0 {
			return fmt.Errorf("%s: choose opened, escalated, or both", pb.Name)
		}
		for _, t := range pb.Triggers {
			if t != store.TriggerOpened && t != store.TriggerEscalated {
				return fmt.Errorf("%s: trigger %q is not opened or escalated", pb.Name, t)
			}
		}
		switch pb.MinSeverity {
		case "", "low", "medium", "high", "critical":
		default:
			return fmt.Errorf("%s: min_severity must be low, medium, high or critical", pb.Name)
		}
		if pb.MinRisk != nil && (*pb.MinRisk < 0 || *pb.MinRisk > 100) {
			return fmt.Errorf("%s: min_risk must be between 0 and 100", pb.Name)
		}
		if len(pb.PolicyNames) > 50 || len(pb.Channels) > 20 {
			return fmt.Errorf("%s: too many policies or channels", pb.Name)
		}
		for _, c := range pb.Channels {
			if !channelNameRe.MatchString(strings.ToLower(strings.TrimSpace(c))) {
				return fmt.Errorf("%s: channel %q is not a channel name", pb.Name, c)
			}
		}
		if len(pb.Steps) == 0 || len(pb.Steps) > automation.MaxSteps {
			return fmt.Errorf("%s: 1 to %d steps", pb.Name, automation.MaxSteps)
		}
		for j, st := range pb.Steps {
			switch st.Type {
			case automation.StepNotify:
				if !slices.Contains(routeKinds, st.RouteKind) {
					return fmt.Errorf("%s step %d: route_kind must be one of %s", pb.Name, j+1, strings.Join(routeKinds, ", "))
				}
			case automation.StepTicket:
				if strings.TrimSpace(st.Destination) == "" {
					return fmt.Errorf("%s step %d: a ticket step names its destination", pb.Name, j+1)
				}
			case automation.StepTag:
				if strings.TrimSpace(st.Tag) == "" {
					return fmt.Errorf("%s step %d: a tag step names its tag", pb.Name, j+1)
				}
			default:
				return fmt.Errorf("%s step %d: a template step is notify, ticket or tag (webhook and assign name things only the customer has)", pb.Name, j+1)
			}
		}
	}
	return nil
}

// playbookPlanChange is one playbook in an adoption plan.
type playbookPlanChange struct {
	Name   string   `json:"name"`
	Action string   `json:"action"` // create, update, disable
	Uses   []string `json:"uses,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// adoptPlaybookTemplate is handleAdoptTemplate for a playbooks template:
// resolve each playbook against this customer, plan, and on apply save them
// as the customer's own playbooks.
func (s *Server) adoptPlaybookTemplate(w http.ResponseWriter, r *http.Request, mode string, id uuid.UUID, ver store.TemplateVersion, in adoptBody) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	ctx := r.Context()
	var doc playbookTemplateDoc
	if err := json.Unmarshal(ver.Document, &doc); err != nil {
		s.fail(w, r, err)
		return
	}
	prev, otherNames := s.adoptionOf(r, p.TenantID, id)

	// Overrides, as for policies: only what this version allows.
	overrides := in.Overrides
	if overrides == nil && prev != nil {
		overrides = prev.Overrides
	}
	byName := map[string]int{}
	for i, pb := range doc.Playbooks {
		byName[strings.ToLower(pb.Name)] = i
	}
	kept := map[string]map[string]json.RawMessage{}
	for name, fields := range overrides {
		i, ok := byName[strings.ToLower(name)]
		if !ok {
			if in.Overrides != nil {
				writeError(w, r, http.StatusBadRequest, fmt.Sprintf("%q is not a playbook in version %d", name, ver.Version))
				return
			}
			continue
		}
		for field, raw := range fields {
			if !slices.Contains(ver.Overridable, field) {
				if in.Overrides != nil {
					writeError(w, r, http.StatusBadRequest, fmt.Sprintf("version %d does not let you set %s", ver.Version, field))
					return
				}
				continue
			}
			var err error
			switch field {
			case "enabled":
				err = json.Unmarshal(raw, &doc.Playbooks[i].Enabled)
			case "min_severity":
				err = json.Unmarshal(raw, &doc.Playbooks[i].MinSeverity)
			case "min_risk":
				var v int
				if err = json.Unmarshal(raw, &v); err == nil {
					doc.Playbooks[i].MinRisk = &v
				}
			}
			if err != nil {
				writeError(w, r, http.StatusBadRequest, fmt.Sprintf("%s.%s: %v", name, field, err))
				return
			}
			if kept[doc.Playbooks[i].Name] == nil {
				kept[doc.Playbooks[i].Name] = map[string]json.RawMessage{}
			}
			kept[doc.Playbooks[i].Name][field] = raw
		}
	}

	// What this customer has, to resolve against.
	existing, err := s.db.ListPlaybooks(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	current := map[string]store.Playbook{}
	for _, pb := range existing {
		current[strings.ToLower(pb.Name)] = pb
	}
	policies, err := s.db.PoliciesAsCode(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	policyIDs := map[string]uuid.UUID{}
	for _, pol := range policies {
		policyIDs[strings.ToLower(pol.Name)] = pol.ID
	}
	routes, err := s.db.ListNotificationRoutes(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	managed := map[string]bool{}
	if prev != nil {
		for _, n := range prev.PolicyNames {
			managed[strings.ToLower(n)] = true
		}
	}
	others := map[string]bool{}
	for _, n := range otherNames {
		others[strings.ToLower(n)] = true
	}

	valid := true
	var changes []playbookPlanChange
	var toSave []store.Playbook
	for _, item := range doc.Playbooks {
		key := strings.ToLower(item.Name)
		c := playbookPlanChange{Name: item.Name, Action: "create"}
		pb := store.Playbook{TenantID: p.TenantID, Name: item.Name, Enabled: item.Enabled, Triggers: item.Triggers,
			MinSeverity: item.MinSeverity, MinRisk: item.MinRisk, SLABreached: item.SLABreached}
		if ex, ok := current[key]; ok {
			c.Action = "update"
			pb.ID = ex.ID
			pb.DeviceGroupIDs = ex.DeviceGroupIDs
			if !managed[key] {
				c.Error = "you already have a playbook with this name; rename yours, or the template cannot manage it"
			}
		}
		if others[key] {
			c.Error = "another template manages a playbook with this name"
		}
		for _, ch := range item.Channels {
			pb.Channels = append(pb.Channels, strings.ToLower(strings.TrimSpace(ch)))
		}
		for _, name := range item.PolicyNames {
			pid, ok := policyIDs[strings.ToLower(strings.TrimSpace(name))]
			if !ok && c.Error == "" {
				c.Error = fmt.Sprintf("you have no policy named %q", name)
			}
			pb.PolicyIDs = append(pb.PolicyIDs, pid)
		}
		var steps []automation.Step
		for _, st := range item.Steps {
			switch st.Type {
			case automation.StepNotify:
				var route *store.NotificationRoute
				for i := range routes {
					if routes[i].Kind == st.RouteKind {
						route = &routes[i]
						break
					}
				}
				if route == nil {
					if c.Error == "" {
						c.Error = fmt.Sprintf("you have no %s notification channel; add one under Notifications", st.RouteKind)
					}
					continue
				}
				rid := route.ID
				steps = append(steps, automation.Step{Type: st.Type, RouteID: &rid})
				c.Uses = append(c.Uses, fmt.Sprintf("notify: your %s channel (%s)", route.Kind, route.Destination))
			case automation.StepTicket:
				if _, err := s.db.TicketingDestinationByName(ctx, p.TenantID, st.Destination); err != nil && c.Error == "" {
					c.Error = fmt.Sprintf("you have no ticketing destination named %q", st.Destination)
				}
				steps = append(steps, automation.Step{Type: st.Type, Destination: st.Destination})
				c.Uses = append(c.Uses, "ticket: "+st.Destination)
			case automation.StepTag:
				steps = append(steps, automation.Step{Type: st.Type, Tag: st.Tag})
			}
		}
		pb.Steps, _ = json.Marshal(steps)
		if c.Error != "" {
			valid = false
		}
		changes = append(changes, c)
		toSave = append(toSave, pb)
	}
	// Playbooks a newer version drops: kept, turned off.
	var dropped []string
	if prev != nil {
		for _, n := range prev.PolicyNames {
			if _, still := byName[strings.ToLower(n)]; still {
				continue
			}
			if ex, ok := current[strings.ToLower(n)]; ok {
				ex.Enabled = false
				toSave = append(toSave, ex)
				dropped = append(dropped, ex.Name)
				changes = append(changes, playbookPlanChange{Name: ex.Name, Action: "disable"})
			}
		}
	}

	out := map[string]any{"version": ver.Version, "overrides": kept, "dropped": dropped,
		"plan": map[string]any{"valid": valid, "changes": changes}}
	if mode == "plan" {
		writeJSON(w, r, http.StatusOK, out)
		return
	}
	if !valid {
		writeJSON(w, r, http.StatusUnprocessableEntity, out)
		return
	}
	by := p.UserID
	names := make([]string, 0, len(doc.Playbooks))
	for _, pb := range toSave {
		if _, err := s.db.SavePlaybook(ctx, pb, &by); err != nil {
			writeError(w, r, http.StatusInternalServerError, "the adoption stopped part-way: "+err.Error()+". Plan again to see what is left.")
			return
		}
		if !slices.Contains(dropped, pb.Name) {
			names = append(names, pb.Name)
		}
	}
	if err := s.db.SaveAdoption(ctx, p.TenantID, store.TemplateAdoption{
		TemplateID: id, Version: ver.Version, Overrides: kept, PolicyNames: names,
		AdoptedAt: time.Now().UTC(), AdoptedBy: p.Email,
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, p, "playbook.template_adopt", p.TenantID.String(), map[string]any{
		"template": id.String(), "version": ver.Version, "playbooks": len(names), "dropped": dropped,
	})
	out["plan"].(map[string]any)["applied"] = true
	writeJSON(w, r, http.StatusOK, out)
}
