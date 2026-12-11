package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/google/uuid"
)

// replayFact is one line of what a held change does, as the approver reads
// it: "Real names on tickets: turns ON for jira-prod".
type replayFact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// maxReplayFactRunes clips one fact's value; a list is cut, not the page.
const maxReplayFactRunes = 200

// replayFacts says what a held change does, from its request's safe fields
// only (final review 2, NEW-M3): an approver used to see "change the
// options of ticketing destination X" and approve real names leaving the
// workspace without being told. Each route has its own allow-list; nothing
// else in the body is read, so a secret (a SIEM token, a ticketing password,
// a client secret) can never reach a fact, and neither can a sealed blob. A
// URL is reduced to its host. An unknown route says nothing beyond the
// summary.
func (s *Server) replayFacts(ctx context.Context, tenantID uuid.UUID, route string, pathValues map[string]string, body []byte) []replayFact {
	var facts []replayFact
	add := func(label, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if utf8.RuneCountInString(value) > maxReplayFactRunes {
			value = string([]rune(value)[:maxReplayFactRunes-1]) + "…"
		}
		facts = append(facts, replayFact{Label: label, Value: value})
	}
	onOff := func(b *bool, on, off string) string {
		if b == nil {
			return ""
		}
		if *b {
			return on
		}
		return off
	}
	switch route {
	case "agentupdate.start":
		var b struct {
			Version string `json:"version"`
			Speed   string `json:"speed"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Agent version", b.Version)
		if b.Speed == "" {
			b.Speed = "standard"
		}
		add("Speed", b.Speed)
	case "vectors.put", "saas.put", "aitier.read":
		var b struct {
			BaseURL string `json:"base_url"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Source", urlHost(b.BaseURL))
	case "connector.create", "connector.update":
		var b struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Remediate bool   `json:"remediate"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Kind", b.Kind)
		add("Name", b.Name)
		add("Remediation", map[bool]string{true: "on: may change sharing and labels in the provider", false: "off (monitor only)"}[b.Remediate])
	case "mdm.put":
		var b struct {
			Kind    string `json:"kind"`
			BaseURL string `json:"base_url"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Kind", b.Kind)
		if b.Kind == "jamf" {
			add("Jamf server", urlHost(b.BaseURL))
		}
	case "siem.put":
		var b struct {
			Name    string `json:"name"`
			Kind    string `json:"kind"`
			URL     string `json:"url"`
			MinRisk *int   `json:"min_risk"`
			Enabled *bool  `json:"enabled"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Destination", b.Name)
		add("Kind", b.Kind)
		add("Sends events to", urlHost(b.URL))
		add("Forwarding", onOff(b.Enabled, "on", "off"))
		if b.MinRisk != nil {
			add("Minimum risk", fmt.Sprint(*b.MinRisk))
		}
	case "siem.delete":
		add("Removes SIEM destination", pathValues["name"])
	case "ticketing.put":
		var b struct {
			Name           string `json:"name"`
			Kind           string `json:"kind"`
			URL            string `json:"url"`
			Enabled        *bool  `json:"enabled"`
			AutoFileTicket *bool  `json:"auto_file_ticket"`
			AutoCreate     *bool  `json:"auto_create"`
			MinSeverity    string `json:"min_severity"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Destination", b.Name)
		add("Kind", b.Kind)
		add("Sends tickets to", urlHost(b.URL))
		add("Destination is", onOff(b.Enabled, "on", "off"))
		add("Opens tickets by itself", onOff(b.AutoCreate, "yes", "no"))
		add("Files a ticket on an SLA breach", onOff(b.AutoFileTicket, "yes", "no"))
		add("Minimum severity", b.MinSeverity)
	case "ticketing.options":
		var b ticketingOptionsBody
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		name := pathValues["name"]
		add("Destination", name)
		add("Real names on tickets", onOff(b.IncludeRealName,
			"turns ON: tickets to "+name+" will carry people's real names, not pseudonyms",
			"turns off: tickets carry pseudonyms"))
		add("Close the ticket when the incident is resolved", onOff(b.CloseOnResolve, "turns on", "turns off"))
	case "ticketing.delete":
		add("Removes ticketing destination", pathValues["name"])
	case "playbook.create", "playbook.update":
		var b struct {
			Name     string          `json:"name"`
			Enabled  *bool           `json:"enabled"`
			Triggers []string        `json:"triggers"`
			Channels []string        `json:"channels"`
			Steps    json.RawMessage `json:"steps"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Playbook", b.Name)
		add("Runs on", strings.Join(b.Triggers, ", "))
		add("Channels", strings.Join(b.Channels, ", "))
		add("Playbook is", onOff(b.Enabled, "on", "off"))
		var steps []json.RawMessage
		if json.Unmarshal(b.Steps, &steps) == nil && len(steps) > 0 {
			add("Steps", plural(len(steps), "step", "steps"))
		}
	case "playbook.delete":
		add("Removes playbook", pathValues["id"])
	case "user.role":
		var b struct {
			Role string `json:"role"`
		}
		_ = json.Unmarshal(body, &b)
		if id, err := uuid.Parse(pathValues["id"]); err == nil {
			if m, err := s.db.GetMember(ctx, tenantID, id); err == nil {
				add("Person", m.Email)
				add("Role now", roleTitleBare(m.Role))
			}
		}
		add("Role granted", roleTitleBare(b.Role))
	case "invitation.create":
		var b createInvitationsRequest
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Invites", strings.Join(b.Emails, ", "))
		add("Role granted", roleTitleBare(b.Role))
	case "service_account.create":
		var b struct {
			Email string `json:"email"`
			Role  string `json:"role"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Service account", b.Email)
		add("Role granted", roleTitleBare(b.Role))
	case "api_key.account":
		var b struct {
			Name string `json:"name"`
			Role string `json:"role"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("API key", b.Name)
		add("Role granted", roleTitleBare(b.Role))
	case "oidc.default_role":
		var b struct {
			DefaultRole string `json:"default_role"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Every account OIDC sign-in creates is", roleTitleBare(b.DefaultRole))
	case "saml.roles":
		var b samlRolesBody
		if json.Unmarshal(body, &b) != nil {
			return nil
		}
		add("Default role for SAML sign-ins", roleTitleBare(b.DefaultRole))
		groups := make([]string, 0, len(b.GroupRoles))
		for g := range b.GroupRoles {
			groups = append(groups, g)
		}
		sort.Strings(groups)
		for _, g := range groups {
			add("IdP group "+g, "becomes "+roleTitleBare(b.GroupRoles[g]))
		}
	case "rbac.user_roles":
		var b struct {
			Roles  []string `json:"roles"`
			Add    []string `json:"add"`
			Remove []string `json:"remove"`
		}
		_ = json.Unmarshal(body, &b)
		if id, err := uuid.Parse(pathValues["id"]); err == nil {
			if m, err := s.db.GetMember(ctx, tenantID, id); err == nil {
				add("Person", m.Email)
				add("Role now", roleTitleBare(m.Role))
			}
		}
		if b.Add != nil || b.Remove != nil {
			// A delta (M-6): only these change; any other custom role the
			// person holds when it is approved stays.
			add("Custom roles it adds", strings.Join(b.Add, ", "))
			add("Custom roles it removes", strings.Join(b.Remove, ", "))
			add("Other custom roles", "Kept as they are when it is approved")
		} else {
			add("Custom roles after the change", strings.Join(b.Roles, ", "))
		}
	case "rbac.role_update":
		var b struct {
			Permissions       []string `json:"permissions"`
			AddPermissions    []string `json:"add_permissions"`
			RemovePermissions []string `json:"remove_permissions"`
		}
		_ = json.Unmarshal(body, &b)
		add("Custom role", pathValues["name"])
		add("Admin-level permissions it will hold", strings.Join(rbac.AdminLevelIn(b.Permissions), ", "))
		if b.AddPermissions != nil || b.RemovePermissions != nil {
			add("Permissions it adds", strings.Join(b.AddPermissions, ", "))
			add("Permissions it removes", strings.Join(b.RemovePermissions, ", "))
		}
	case "scim.group_role":
		var b struct {
			Role string `json:"role"`
		}
		_ = json.Unmarshal(body, &b)
		if id, err := uuid.Parse(pathValues["id"]); err == nil {
			if g, err := s.db.GetSCIMGroup(ctx, tenantID, id); err == nil {
				add("SCIM group", g.DisplayName)
			}
		}
		add("Its members become", roleTitleBare(b.Role))
	}
	return facts
}

// urlHost is a destination URL reduced to its host (and port): never its
// path, query or credentials, any of which can carry a token.
func urlHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "//" + raw // host:port, as a syslog destination is written
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}
