package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// SIEM inbound (the receiving half of a SIEM destination). A SIEM or SOAR
// posts to POST /api/v1/siem-inbound/{name} with an API key that carries the
// siem:inbound scope and nothing else (requiredScope), naming the destination
// it is. One endpoint, four message types:
//
//	incident_update  an analyst's status, assignment or comment in the SIEM,
//	                 applied to the DSS ONE incident
//	alert            a SIEM detection, opened as an incident (deduplicated on
//	                 the SIEM's own id, so a repeat counts on the same one)
//	action           isolate or release a device, under the same capability
//	                 switch and limits as the console
//	indicators       SHA-256 file hashes into app control, domains into the
//	                 destination list siem-<name>, for policies to block
//
// Every act is checked against the key's role exactly as the console's own
// routes are (s.require), and audited with via=siem_inbound and the
// destination, so the customer's trail says which SIEM did what.

const (
	siemInboundScope     = "siem:inbound"
	siemInboundMaxHashes = 200
	siemInboundMaxDomain = 200
	siemTextMax          = 4000
)

type siemInboundRequest struct {
	Type string `json:"type"`

	// incident_update
	IncidentID     string `json:"incident_id"`
	IncidentNumber string `json:"incident_number"`
	Status         string `json:"status"`
	Resolution     string `json:"resolution"`
	AssigneeEmail  string `json:"assignee_email"`
	Note           string `json:"note"`

	// alert
	ExternalID  string `json:"external_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	User        string `json:"user"`
	Hostname    string `json:"hostname"`
	DeviceID    string `json:"device_id"`
	URL         string `json:"url"`

	// action
	Action        string `json:"action"`
	Reason        string `json:"reason"`
	DurationHours int    `json:"duration_hours"`

	// indicators
	Hashes  []string `json:"hashes"`
	Domains []string `json:"domains"`
	Label   string   `json:"label"`
}

func (s *Server) handleSIEMInbound(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// A key minted for this purpose, or a person testing from a session. A key
	// with other scopes never reaches here (requiredScope), and a legacy
	// unscoped key is refused: inbound acts are named by their scope.
	if p.ServiceAccountTokenID != uuid.Nil && !containsString(p.Scopes, siemInboundScope) {
		writeError(w, r, http.StatusForbidden, "this key does not carry the siem:inbound scope")
		return
	}
	name := r.PathValue("name")
	dest, found, err := s.siemDestinationNamed(r, p.TenantID, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !found {
		writeError(w, r, http.StatusNotFound, "no SIEM destination is named "+strconv.Quote(name))
		return
	}
	var req siemInboundRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in := siemInbound{s: s, w: w, r: r, dest: dest}
	switch req.Type {
	case "incident_update":
		in.incidentUpdate(req)
	case "alert":
		in.alert(req)
	case "action":
		in.action(req)
	case "indicators":
		in.indicators(req)
	default:
		writeError(w, r, http.StatusBadRequest, "type must be incident_update, alert, action or indicators")
	}
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) siemDestinationNamed(r *http.Request, tenantID uuid.UUID, name string) (store.SIEMDestination, bool, error) {
	all, err := s.db.ListSIEMDestinations(r.Context(), tenantID)
	if err != nil {
		return store.SIEMDestination{}, false, err
	}
	for _, d := range all {
		if d.Name == name {
			return d, true, nil
		}
	}
	return store.SIEMDestination{}, false, nil
}

type siemInbound struct {
	s    *Server
	w    http.ResponseWriter
	r    *http.Request
	dest store.SIEMDestination
}

func (in siemInbound) author() string { return "SIEM (" + in.dest.Name + ")" }

func (in siemInbound) audit(p tenancy.Principal, action, targetType, target string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["via"] = "siem_inbound"
	detail["destination"] = in.dest.Name
	in.s.auditOn(in.r, p, action, targetType, target, detail)
}

// incidentID takes the incident's id, or the number the console and the
// outbound payloads show (1043 or INC-1043).
func (in siemInbound) incidentID(p tenancy.Principal, req siemInboundRequest) (uuid.UUID, bool) {
	if req.IncidentID != "" {
		id, err := uuid.Parse(req.IncidentID)
		if err != nil {
			writeError(in.w, in.r, http.StatusBadRequest, "incident_id is not a valid id")
			return uuid.Nil, false
		}
		return id, true
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(req.IncidentNumber)), "INC-"), 10, 64)
	if err != nil || n <= 0 {
		writeError(in.w, in.r, http.StatusBadRequest, "incident_id or incident_number is required")
		return uuid.Nil, false
	}
	id, err := in.s.db.IncidentIDByNumber(in.r.Context(), p.TenantID, n)
	if errors.Is(err, store.ErrIncidentNotFound) {
		writeError(in.w, in.r, http.StatusNotFound, "no incident has that number")
		return uuid.Nil, false
	}
	if err != nil {
		in.s.fail(in.w, in.r, err)
		return uuid.Nil, false
	}
	return id, true
}

func (in siemInbound) incidentUpdate(req siemInboundRequest) {
	p, ok := in.s.require(in.w, in.r, rbac.IncidentTriage)
	if !ok {
		return
	}
	id, ok := in.incidentID(p, req)
	if !ok {
		return
	}
	ctx := in.r.Context()
	if _, err := in.s.db.GetIncident(ctx, p.TenantID, id); err != nil {
		writeError(in.w, in.r, http.StatusNotFound, "incident not found")
		return
	}
	if req.Status == "" && req.AssigneeEmail == "" && strings.TrimSpace(req.Note) == "" {
		writeError(in.w, in.r, http.StatusBadRequest, "send a status, an assignee_email or a note")
		return
	}
	applied := map[string]any{}

	if email := strings.TrimSpace(req.AssigneeEmail); email != "" {
		u, err := in.s.db.UserByEmail(ctx, p.TenantID, email)
		if err != nil || u.Disabled || !canTriageRole(u.Role) {
			writeError(in.w, in.r, http.StatusBadRequest, "assignee_email is not a workspace member who can triage incidents")
			return
		}
		if err := in.s.db.AssignIncidentIf(ctx, p.TenantID, id, &u.ID, store.IncidentPrecondition{}); err != nil {
			in.s.writeIncidentWriteError(in.w, in.r, err)
			return
		}
		in.audit(p, "incident.assign", "incident", id.String(), map[string]any{"assigned_to": u.ID.String()})
		applied["assigned_to"] = u.Email
	}

	switch req.Status {
	case "":
	case "new", "investigating", "waiting":
		if err := in.s.db.SetIncidentStatusIf(ctx, p.TenantID, id, req.Status, store.IncidentPrecondition{}); err != nil {
			in.s.writeIncidentWriteError(in.w, in.r, err)
			return
		}
		in.audit(p, "incident.status", "incident", id.String(), map[string]any{"status": req.Status})
		applied["status"] = req.Status
	case "resolved", "closed":
		res := req.Resolution
		if res == "" {
			res = "true_positive"
		}
		if res != "true_positive" && res != "false_positive" && res != "accepted_risk" {
			writeError(in.w, in.r, http.StatusBadRequest, "resolution must be true_positive, false_positive or accepted_risk")
			return
		}
		if err := in.s.db.ResolveIncidentAs(ctx, p.TenantID, id, store.Resolution{Resolution: res}, p.UserID); err != nil {
			in.s.writeIncidentWriteError(in.w, in.r, err)
			return
		}
		in.audit(p, "incident.resolve", "incident", id.String(), map[string]any{"resolution": res})
		in.s.emitIncidentResolved(in.r, p, id, res)
		applied["status"], applied["resolution"] = "resolved", res
	default:
		writeError(in.w, in.r, http.StatusBadRequest, "status must be new, investigating, waiting or resolved")
		return
	}

	if note := strings.TrimSpace(req.Note); note != "" {
		if utf8.RuneCountInString(note) > siemTextMax {
			writeError(in.w, in.r, http.StatusBadRequest, fmt.Sprintf("note is longer than %d characters", siemTextMax))
			return
		}
		if err := in.s.db.AddSystemIncidentNote(ctx, p.TenantID, id, in.author(), note); err != nil {
			in.s.writeIncidentWriteError(in.w, in.r, err)
			return
		}
		in.audit(p, "incident.note", "incident", id.String(), nil)
		applied["note"] = true
	}
	writeJSON(in.w, in.r, http.StatusOK, map[string]any{"incident_id": id, "applied": applied})
}

var siemSeverities = map[string]string{
	"low": "low", "informational": "low", "info": "low",
	"medium": "medium", "moderate": "medium",
	"high":     "high",
	"critical": "critical",
}

func (in siemInbound) alert(req siemInboundRequest) {
	p, ok := in.s.require(in.w, in.r, rbac.IncidentTriage)
	if !ok {
		return
	}
	ext := strings.TrimSpace(req.ExternalID)
	title := strings.TrimSpace(req.Title)
	if ext == "" || len(ext) > 200 {
		writeError(in.w, in.r, http.StatusBadRequest, "external_id is required (the SIEM's own alert id, at most 200 characters)")
		return
	}
	if title == "" || utf8.RuneCountInString(title) > 300 {
		writeError(in.w, in.r, http.StatusBadRequest, "title is required, at most 300 characters")
		return
	}
	if utf8.RuneCountInString(req.Description) > siemTextMax {
		writeError(in.w, in.r, http.StatusBadRequest, fmt.Sprintf("description is longer than %d characters", siemTextMax))
		return
	}
	severity := "medium"
	if req.Severity != "" {
		sev, ok := siemSeverities[strings.ToLower(strings.TrimSpace(req.Severity))]
		if !ok {
			writeError(in.w, in.r, http.StatusBadRequest, "severity must be low, medium, high or critical")
			return
		}
		severity = sev
	}
	if len(req.User) > 320 {
		writeError(in.w, in.r, http.StatusBadRequest, "user is too long")
		return
	}
	var devicePtr *uuid.UUID
	if req.DeviceID != "" || req.Hostname != "" {
		id, ok := in.device(p, req)
		if !ok {
			return
		}
		devicePtr = &id
	}
	id, created, err := in.s.db.UpsertSIEMAlertIncident(in.r.Context(), p.TenantID, store.SIEMAlert{
		Destination: in.dest.Name, ExternalID: ext, Severity: severity,
		UserRef: strings.TrimSpace(req.User), DeviceID: devicePtr,
	})
	if err != nil {
		in.s.fail(in.w, in.r, err)
		return
	}
	body := title
	if d := strings.TrimSpace(req.Description); d != "" {
		body += "\n\n" + d
	}
	if u := strings.TrimSpace(req.URL); u != "" && (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) && len(u) <= 2000 {
		body += "\n\nIn the SIEM: " + u
	}
	if err := in.s.db.AddSystemIncidentNote(in.r.Context(), p.TenantID, id, in.author(), body); err != nil {
		in.s.fail(in.w, in.r, err)
		return
	}
	action := "incident.siem_alert"
	in.audit(p, action, "incident", id.String(), map[string]any{
		"external_id": ext, "severity": severity, "created": created,
	})
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(in.w, in.r, status, map[string]any{"incident_id": id, "created": created})
}

// device finds the device an alert or action names, by id or hostname.
func (in siemInbound) device(p tenancy.Principal, req siemInboundRequest) (uuid.UUID, bool) {
	if req.DeviceID != "" {
		id, err := uuid.Parse(req.DeviceID)
		if err != nil {
			writeError(in.w, in.r, http.StatusBadRequest, "device_id is not a valid id")
			return uuid.Nil, false
		}
		if _, err := in.s.db.DeviceByID(in.r.Context(), p.TenantID, id); err != nil {
			writeError(in.w, in.r, http.StatusNotFound, "device not found")
			return uuid.Nil, false
		}
		return id, true
	}
	id, err := in.s.db.DeviceIDByHostname(in.r.Context(), p.TenantID, req.Hostname)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(in.w, in.r, http.StatusNotFound, "no enrolled device has hostname "+strconv.Quote(req.Hostname))
		return uuid.Nil, false
	}
	if err != nil {
		in.s.fail(in.w, in.r, err)
		return uuid.Nil, false
	}
	return id, true
}

func (in siemInbound) action(req siemInboundRequest) {
	switch req.Action {
	case "isolate":
		in.isolate(req)
	case "release":
		in.release(req)
	default:
		writeError(in.w, in.r, http.StatusBadRequest, "action must be isolate or release")
	}
}

func (in siemInbound) isolate(req siemInboundRequest) {
	p, c, ok := in.s.requireCapability(in.w, in.r, rbac.DeviceIsolate, protocol.CapabilityDeviceIsolation)
	if !ok {
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(reason); n < isolationReasonMin || n > isolationReasonMax {
		writeError(in.w, in.r, http.StatusBadRequest,
			fmt.Sprintf("reason is required, %d to %d characters; it goes in the audit log", isolationReasonMin, isolationReasonMax))
		return
	}
	opts := itops.IsolationOptionsOf(c.Options)
	hours := req.DurationHours
	if hours == 0 {
		hours = min(24, opts.MaxHours)
	}
	if hours < 1 || hours > opts.MaxHours {
		writeError(in.w, in.r, http.StatusBadRequest, fmt.Sprintf("duration_hours must be between 1 and %d", opts.MaxHours))
		return
	}
	deviceID, ok := in.device(p, req)
	if !ok {
		return
	}
	dev, err := in.s.db.DeviceByID(in.r.Context(), p.TenantID, deviceID)
	if err != nil {
		in.s.deviceLookupFailed(in.w, in.r, err)
		return
	}
	if dev.Retired() {
		writeError(in.w, in.r, http.StatusConflict, "a retired device cannot be isolated")
		return
	}
	if !in.s.itops.Ready() {
		writeError(in.w, in.r, http.StatusServiceUnavailable, "isolation needs a key encryption key on this deployment")
		return
	}
	allow, err := json.Marshal(opts.Allow)
	if err != nil {
		in.s.fail(in.w, in.r, err)
		return
	}
	reason = "SIEM " + in.dest.Name + ": " + reason
	iso, err := in.s.db.CreateIsolation(in.r.Context(), p.TenantID, store.NewIsolation{
		DeviceID: deviceID, Reason: reason, RequestedBy: p.UserID,
		ExpiresAt: time.Now().UTC().Add(time.Duration(hours) * time.Hour),
		Allow:     allow, AllowDNS: opts.AllowDNS,
	})
	if errors.Is(err, store.ErrAlreadyIsolated) {
		writeErrorCode(in.w, in.r, http.StatusConflict, "already_isolated", "this device is already isolated", nil)
		return
	}
	if err != nil {
		in.s.fail(in.w, in.r, err)
		return
	}
	in.audit(p, "device.isolate", "device", deviceID.String(), map[string]any{
		"isolation": iso.ID.String(), "hostname": dev.Hostname, "reason": reason,
		"expires_at": iso.ExpiresAt, "hours": hours,
	})
	in.s.pushOps(in.r, p, deviceID, protocol.CommandKindIsolate)
	in.s.itops.Notify(in.r.Context(), p.TenantID, notify.DeviceIsolated, notify.Payload{
		Title: "Isolating " + dev.Hostname,
		Body: fmt.Sprintf("The SIEM %s ordered %s off the network until %s: %s", in.dest.Name, dev.Hostname,
			iso.ExpiresAt.Format(time.RFC1123), reason),
		Link: "/devices",
	})
	writeJSON(in.w, in.r, http.StatusCreated, iso)
}

func (in siemInbound) release(req siemInboundRequest) {
	p, ok := in.s.require(in.w, in.r, rbac.DeviceRelease)
	if !ok {
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(reason); n < releaseReasonMin || n > isolationReasonMax {
		writeError(in.w, in.r, http.StatusBadRequest, "reason is required: say why the device is being released")
		return
	}
	deviceID, ok := in.device(p, req)
	if !ok {
		return
	}
	dev, err := in.s.db.DeviceByID(in.r.Context(), p.TenantID, deviceID)
	if err != nil {
		in.s.deviceLookupFailed(in.w, in.r, err)
		return
	}
	reason = "SIEM " + in.dest.Name + ": " + reason
	iso, err := in.s.db.ReleaseIsolation(in.r.Context(), p.TenantID, deviceID, p.UserID, reason)
	if errors.Is(err, store.ErrNotIsolated) {
		writeErrorCode(in.w, in.r, http.StatusConflict, "not_isolated", "this device is not isolated", nil)
		return
	}
	if err != nil {
		in.s.fail(in.w, in.r, err)
		return
	}
	in.audit(p, "device.release", "device", deviceID.String(), map[string]any{
		"isolation": iso.ID.String(), "hostname": dev.Hostname, "reason": reason,
	})
	in.s.pushOps(in.r, p, deviceID, protocol.CommandKindRelease)
	writeJSON(in.w, in.r, http.StatusOK, iso)
}

var sha256HexRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// indicators adds file hashes to app control and domains to the
// destination list siem-<name>. Already-listed entries are skipped, not
// refused, so a SIEM can send its whole current list each time.
func (in siemInbound) indicators(req siemInboundRequest) {
	if len(req.Hashes) == 0 && len(req.Domains) == 0 {
		writeError(in.w, in.r, http.StatusBadRequest, "send hashes, domains or both")
		return
	}
	if len(req.Hashes) > siemInboundMaxHashes || len(req.Domains) > siemInboundMaxDomain {
		writeError(in.w, in.r, http.StatusBadRequest,
			fmt.Sprintf("at most %d hashes and %d domains per message", siemInboundMaxHashes, siemInboundMaxDomain))
		return
	}
	for _, h := range req.Hashes {
		if !sha256HexRE.MatchString(strings.TrimSpace(h)) {
			writeError(in.w, in.r, http.StatusBadRequest, "hashes must be SHA-256, 64 hex characters: "+strconv.Quote(h))
			return
		}
	}
	label := strings.TrimSpace(req.Label)
	if utf8.RuneCountInString(label) > 200 {
		writeError(in.w, in.r, http.StatusBadRequest, "label is longer than 200 characters")
		return
	}
	out := map[string]any{}

	if len(req.Hashes) > 0 {
		p, ok := in.s.require(in.w, in.r, rbac.AppControlManage)
		if !ok {
			return
		}
		note := "From SIEM " + in.dest.Name
		if label != "" {
			note += ": " + label
		}
		added, skipped := 0, 0
		for _, h := range req.Hashes {
			_, err := in.s.db.AddAppRule(in.r.Context(), p.TenantID, store.AppRule{
				Match: "sha256", Value: strings.ToLower(strings.TrimSpace(h)), Note: note, CreatedBy: p.Email,
			})
			switch {
			case errors.Is(err, store.ErrAppRuleExists):
				skipped++
			case errors.Is(err, store.ErrTooManyAppRule):
				writeError(in.w, in.r, http.StatusConflict,
					fmt.Sprintf("app control holds at most %d rules; %d of these were added first", store.MaxAppRules, added))
				return
			case err != nil:
				in.s.fail(in.w, in.r, err)
				return
			default:
				added++
			}
		}
		in.audit(p, "app_control.rule.add", "app_control", "sha256", map[string]any{
			"added": added, "already_listed": skipped, "note": note,
		})
		out["hashes"] = map[string]int{"added": added, "already_listed": skipped}
	}

	if len(req.Domains) > 0 {
		p, ok := in.s.require(in.w, in.r, rbac.PolicyPublish)
		if !ok {
			return
		}
		added, total, err := in.mergeDomains(p, req.Domains)
		if err != nil {
			var bad badDomainsError
			if errors.As(err, &bad) {
				writeError(in.w, in.r, http.StatusBadRequest, string(bad))
				return
			}
			in.s.fail(in.w, in.r, err)
			return
		}
		out["domains"] = map[string]any{"added": added, "list": siemDomainListSlug(in.dest.Name), "listed": total}
	}
	writeJSON(in.w, in.r, http.StatusOK, out)
}

type badDomainsError string

func (e badDomainsError) Error() string { return string(e) }

func siemDomainListSlug(dest string) string { return "siem-" + dest }

// mergeDomains adds domains to the destination list siem-<name>, creating it
// the first time. A policy blocks them by naming that list.
func (in siemInbound) mergeDomains(p tenancy.Principal, domains []string) (added, total int, err error) {
	ctx := in.r.Context()
	slug := siemDomainListSlug(in.dest.Name)
	existing, getErr := in.s.db.GetDestinationGroup(ctx, p.TenantID, slug)
	have := map[string]bool{}
	merged := []string{}
	if getErr == nil {
		for _, d := range existing.Domains {
			have[d] = true
			merged = append(merged, d)
		}
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !have[d] {
			have[d] = true
			merged = append(merged, d)
			added++
		}
	}
	g, msg := destinationGroupFromRequest(destinationGroupRequest{
		Slug: slug, Name: "Blocked by SIEM " + in.dest.Name, Domains: merged, AccountKind: "mixed",
	})
	if msg != "" {
		return 0, 0, badDomainsError(msg)
	}
	if added == 0 && getErr == nil {
		return 0, len(merged), nil
	}
	g.TenantID, g.CreatedBy = p.TenantID, &p.UserID
	action := "destination_group.update"
	if getErr != nil {
		action = "destination_group.create"
		_, err = in.s.db.CreateDestinationGroup(ctx, g)
	} else {
		g.Name = existing.Name
		g.Kind = existing.Kind
		g.AccountKind = existing.AccountKind
		_, err = in.s.db.UpdateDestinationGroup(ctx, g, nil)
	}
	if err != nil {
		return 0, 0, err
	}
	in.audit(p, action, "destination_group", slug, map[string]any{"added": added, "domains": len(merged)})
	return added, len(merged), nil
}
