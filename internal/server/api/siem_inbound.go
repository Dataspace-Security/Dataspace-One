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
	"github.com/jackc/pgx/v5"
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
	// Only a key minted for this: a console session would reach isolation
	// without its step-up, and a legacy unscoped key is refused because
	// inbound acts are named by their scope. A key with other scopes never
	// reaches here (requiredScope).
	if p.ServiceAccountTokenID == uuid.Nil || !containsString(p.Scopes, siemInboundScope) {
		writeError(w, r, http.StatusForbidden, "send this with an API key that carries the siem:inbound scope")
		return
	}
	name := r.PathValue("name")
	// A key answers for one destination: the audit trail names the SIEM, and a
	// key minted for one must not act, or write the domain list, as another.
	if want := apiKeyAccountEmail(siemInboundKeyName(name)); !strings.EqualFold(p.Email, want) {
		writeError(w, r, http.StatusForbidden,
			"this key belongs to another destination; a key for "+strconv.Quote(name)+" is named "+strconv.Quote(siemInboundKeyName(name)))
		return
	}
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

// siemInboundKeyName is the API key (and service account) name a
// destination's inbound key carries. The console mints it under this name
// (SiemInbound.tsx inboundKeyName); the handler checks it. Destination names
// are at most 63 characters, so the name is at most 71 and is not cut.
func siemInboundKeyName(destination string) string { return "siem-in-" + destination }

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
	// Everything is checked before anything is written, so a refused request
	// changes nothing and a SIEM that retries on 4xx repeats no partial work.
	//
	// "closed" used to be read as "resolved". It is a status of its own now
	// (PRD 51): a SIEM that closes a case resolves it, if it was still open,
	// and closes it, so its verdict is final here too.
	status := req.Status
	note := strings.TrimSpace(req.Note)
	email := strings.TrimSpace(req.AssigneeEmail)
	if status == "" && email == "" && note == "" {
		writeError(in.w, in.r, http.StatusBadRequest, "send a status, an assignee_email or a note")
		return
	}
	resolution := req.Resolution
	switch {
	case status == "" || store.IncidentOpen(status):
		if resolution != "" {
			writeError(in.w, in.r, http.StatusBadRequest, "a resolution goes with status resolved or closed")
			return
		}
	case status == store.IncidentResolved || status == store.IncidentClosed:
		if resolution != "" && !validResolutions[resolution] {
			writeError(in.w, in.r, http.StatusBadRequest, "resolution must be true_positive, false_positive or accepted_risk")
			return
		}
	default:
		writeError(in.w, in.r, http.StatusBadRequest,
			"status must be new, triaged, investigating, waiting, escalated, resolved or closed")
		return
	}
	if utf8.RuneCountInString(note) > siemTextMax {
		writeError(in.w, in.r, http.StatusBadRequest, fmt.Sprintf("note is longer than %d characters", siemTextMax))
		return
	}
	id, ok := in.incidentID(p, req)
	if !ok {
		return
	}
	ctx := in.r.Context()
	current, err := in.s.db.GetIncident(ctx, p.TenantID, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, store.ErrIncidentNotFound) {
			writeError(in.w, in.r, http.StatusNotFound, "incident not found")
			return
		}
		in.s.fail(in.w, in.r, err)
		return
	}
	var assignee store.User
	if email != "" {
		u, err := in.s.db.UserByEmail(ctx, p.TenantID, email)
		if err != nil || u.Disabled || !canTriageRole(u.Role) {
			writeError(in.w, in.r, http.StatusBadRequest, "assignee_email is not a workspace member who can triage incidents")
			return
		}
		assignee = u
	}

	applied := map[string]any{}
	if email != "" {
		if err := in.s.db.AssignIncidentIf(ctx, p.TenantID, id, &assignee.ID, store.IncidentPrecondition{}); err != nil {
			in.s.writeIncidentWriteError(in.w, in.r, err)
			return
		}
		in.audit(p, "incident.assign", "incident", id.String(), map[string]any{"assigned_to": assignee.ID.String()})
		applied["assigned_to"] = assignee.Email
	}
	// The same transition table the console is held to: a SIEM cannot move
	// a case anywhere an analyst could not (409 invalid_transition).
	change := store.IncidentChange{Actor: in.author()}
	if email != "" && (current.Status == store.IncidentNew || current.Status == store.IncidentTriaged) {
		// The assignment above moved it to investigating.
		current.Status = store.IncidentInvestigating
	}
	switch {
	case store.IncidentOpen(status):
		if err := in.s.db.SetIncidentStatusAs(ctx, p.TenantID, id, status, change, store.IncidentPrecondition{}); err != nil {
			in.s.writeIncidentWriteError(in.w, in.r, err)
			return
		}
		in.audit(p, "incident.status", "incident", id.String(), map[string]any{"status": status})
		applied["status"] = status
	case status == store.IncidentResolved || status == store.IncidentClosed:
		// Resolve when the case is still open, or when it is resolved and the
		// SIEM names a different verdict. "resolved" sent for a closed case
		// is passed to ResolveIncidentAs too, which refuses it with the
		// transition table's reason: a closed verdict changes only by
		// reopening. "closed" sent for a closed case resolves nothing and
		// closes nothing -- a retried request is harmless.
		needResolve := store.IncidentOpen(current.Status) ||
			(current.Status == store.IncidentResolved && resolution != "" &&
				(current.Resolution == nil || *current.Resolution != resolution)) ||
			(status == store.IncidentResolved && current.Status == store.IncidentClosed)
		if needResolve {
			if resolution == "" {
				resolution = "true_positive"
			}
			if err := in.s.db.ResolveIncidentAs(ctx, p.TenantID, id,
				store.Resolution{Resolution: resolution, Change: change}, p.UserID); err != nil {
				in.s.writeIncidentWriteError(in.w, in.r, err)
				return
			}
			in.audit(p, "incident.resolve", "incident", id.String(), map[string]any{"resolution": resolution})
			in.s.emitIncidentResolved(in.r, p, id, resolution)
			applied["resolution"] = resolution
		}
		applied["status"] = store.IncidentResolved
		if status == store.IncidentClosed {
			if err := in.s.db.SetIncidentStatusAs(ctx, p.TenantID, id, store.IncidentClosed, change, store.IncidentPrecondition{}); err != nil {
				in.s.writeIncidentWriteError(in.w, in.r, err)
				return
			}
			in.audit(p, "incident.status", "incident", id.String(), map[string]any{"status": store.IncidentClosed})
			applied["status"] = store.IncidentClosed
		}
	}
	if note != "" {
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
	// A device the SIEM names but this workspace has not enrolled does not drop
	// the alert: the incident opens without a device and the note keeps the
	// name. A malformed device_id is still refused.
	var devicePtr *uuid.UUID
	unmatchedHost := ""
	if req.DeviceID != "" {
		id, ok := in.device(p, req)
		if !ok {
			return
		}
		devicePtr = &id
	} else if host := strings.TrimSpace(req.Hostname); host != "" {
		if len(host) > 255 {
			writeError(in.w, in.r, http.StatusBadRequest, "hostname is too long")
			return
		}
		id, err := in.s.db.DeviceIDByHostname(in.r.Context(), p.TenantID, host)
		switch {
		case errors.Is(err, store.ErrDeviceNotFound):
			unmatchedHost = host
		case err != nil:
			in.s.fail(in.w, in.r, err)
			return
		default:
			devicePtr = &id
		}
	}
	res, err := in.s.db.UpsertSIEMAlertIncident(in.r.Context(), p.TenantID, store.SIEMAlert{
		Destination: in.dest.Name, ExternalID: ext, Severity: severity,
		UserRef: strings.TrimSpace(req.User), DeviceID: devicePtr,
	})
	if err != nil {
		in.s.fail(in.w, in.r, err)
		return
	}
	id := res.ID
	// The alert's text goes on the incident once, when it opens or reopens; a
	// repeat while it is open only counts.
	if res.Created || res.Reopened {
		body := title
		if d := strings.TrimSpace(req.Description); d != "" {
			body += "\n\n" + d
		}
		if unmatchedHost != "" {
			body += "\n\nHost in the SIEM: " + unmatchedHost + " (not an enrolled device)"
		}
		if u := strings.TrimSpace(req.URL); u != "" && (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) && len(u) <= 2000 {
			body += "\n\nIn the SIEM: " + u
		}
		if err := in.s.db.AddSystemIncidentNote(in.r.Context(), p.TenantID, id, in.author(), body); err != nil {
			in.s.fail(in.w, in.r, err)
			return
		}
	}
	in.audit(p, "incident.siem_alert", "incident", id.String(), map[string]any{
		"external_id": ext, "severity": severity, "created": res.Created, "reopened": res.Reopened,
	})
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	created := res.Created
	writeJSON(in.w, in.r, status, map[string]any{"incident_id": id, "created": created, "reopened": res.Reopened})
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
	// The same step-up the console asks for: it waves an admin-role key
	// through and holds an owner-role one to its own rule (requireStepUp).
	if !in.s.requireStepUp(in.w, in.r, p, "device.isolate") {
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
// destination list for this SIEM. Already-listed entries are skipped, not
// refused, so a SIEM can send its whole current list each time. Both
// permissions and every entry are checked before anything is written.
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
	hashes := make([]string, 0, len(req.Hashes))
	for _, h := range req.Hashes {
		h = strings.ToLower(strings.TrimSpace(h))
		if !sha256HexRE.MatchString(h) {
			writeError(in.w, in.r, http.StatusBadRequest, "hashes must be SHA-256, 64 hex characters: "+strconv.Quote(h))
			return
		}
		hashes = append(hashes, h)
	}
	label := strings.TrimSpace(req.Label)
	if utf8.RuneCountInString(label) > 200 {
		writeError(in.w, in.r, http.StatusBadRequest, "label is longer than 200 characters")
		return
	}
	var domains []string
	if len(req.Domains) > 0 {
		// Validated on their own, the way a list save validates them.
		g, msg := destinationGroupFromRequest(destinationGroupRequest{
			Slug: siemDomainListSlug(in.dest.Name), Name: siemDomainListName(in.dest.Name), Domains: req.Domains,
		})
		if msg != "" {
			writeError(in.w, in.r, http.StatusBadRequest, msg)
			return
		}
		domains = g.Domains
	}
	var p tenancy.Principal
	var ok bool
	if len(hashes) > 0 {
		if p, ok = in.s.require(in.w, in.r, rbac.AppControlManage); !ok {
			return
		}
	}
	if len(domains) > 0 {
		if p, ok = in.s.require(in.w, in.r, rbac.PolicyPublish); !ok {
			return
		}
	}

	out := map[string]any{}
	if len(hashes) > 0 {
		note := "From SIEM " + in.dest.Name
		if label != "" {
			note += ": " + label
		}
		added, skipped := 0, 0
		for _, h := range hashes {
			_, err := in.s.db.AddAppRule(in.r.Context(), p.TenantID, store.AppRule{
				Match: "sha256", Value: h, Note: note, CreatedBy: p.Email,
			})
			switch {
			case errors.Is(err, store.ErrAppRuleExists):
				skipped++
			case errors.Is(err, store.ErrTooManyAppRule):
				if added > 0 {
					in.audit(p, "app_control.rule.add", "app_control", "sha256", map[string]any{
						"added": added, "already_listed": skipped, "note": note,
					})
				}
				writeError(in.w, in.r, http.StatusConflict,
					fmt.Sprintf("app control holds at most %d rules; %d of these were added before it filled", store.MaxAppRules, added))
				return
			case err != nil:
				in.s.fail(in.w, in.r, err)
				return
			default:
				added++
			}
		}
		if added > 0 {
			in.audit(p, "app_control.rule.add", "app_control", "sha256", map[string]any{
				"added": added, "already_listed": skipped, "note": note,
			})
		}
		out["hashes"] = map[string]int{"added": added, "already_listed": skipped}
	}
	if len(domains) > 0 {
		added, total, err := in.mergeDomains(p, domains)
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

// siemDomainListSlug is the destination list a SIEM's domains go to, within
// the 63-character slug limit (a destination name may itself be 63).
func siemDomainListSlug(dest string) string {
	s := "siem-" + dest
	if len(s) > 63 {
		s = s[:63]
	}
	return s
}

func siemDomainListName(dest string) string { return "Blocked by SIEM " + dest }

// mergeDomains adds domains (already validated) to the SIEM's destination
// list, creating it the first time. Read and write are checked against each
// other: a concurrent post, or an administrator's edit in the console, is
// read again and merged rather than overwritten.
func (in siemInbound) mergeDomains(p tenancy.Principal, domains []string) (added, total int, err error) {
	ctx := in.r.Context()
	slug := siemDomainListSlug(in.dest.Name)
	for attempt := 0; attempt < 5; attempt++ {
		existing, getErr := in.s.db.GetDestinationGroup(ctx, p.TenantID, slug)
		missing := errors.Is(getErr, pgx.ErrNoRows)
		if getErr != nil && !missing {
			return 0, 0, getErr
		}
		have := map[string]bool{}
		merged := []string{}
		if !missing {
			for _, d := range existing.Domains {
				have[d] = true
				merged = append(merged, d)
			}
		}
		added = 0
		for _, d := range domains {
			if !have[d] {
				have[d] = true
				merged = append(merged, d)
				added++
			}
		}
		if added == 0 && !missing {
			return 0, len(merged), nil
		}
		g := store.DestinationGroup{
			TenantID: p.TenantID, Slug: slug, Name: siemDomainListName(in.dest.Name), Domains: merged,
			AccountKind: "mixed", CreatedBy: &p.UserID,
		}
		action := "destination_group.create"
		if missing {
			_, err = in.s.db.CreateDestinationGroup(ctx, g)
		} else {
			action = "destination_group.update"
			g.Name, g.Kind, g.AccountKind = existing.Name, existing.Kind, existing.AccountKind
			expected := existing.UpdatedAt
			_, err = in.s.db.UpdateDestinationGroup(ctx, g, &expected)
		}
		var exists *store.ErrDestinationGroupExists
		var stale *store.ErrDestinationGroupStale
		if errors.As(err, &exists) || errors.As(err, &stale) {
			continue // someone else wrote it first: read again and merge
		}
		if err != nil {
			return 0, 0, err
		}
		in.audit(p, action, "destination_group", slug, map[string]any{"added": added, "domains": len(merged)})
		return added, len(merged), nil
	}
	return 0, 0, errors.New("destination list kept changing while merging; try again")
}
