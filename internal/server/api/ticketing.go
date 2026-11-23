package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/ticketing"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ticketingNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

type ticketingRequest struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Secret  string `json:"secret,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
	// AutoFileTicket files a ticket to this destination the moment an
	// incident breaches its SLA -- see 0037_ticketing_auto_file.sql. Like
	// Enabled, a PUT replaces the stored value wholesale, so a client that
	// wants to keep it on must keep sending it on.
	AutoFileTicket *bool `json:"auto_file_ticket,omitempty"`
}

func (s *Server) handleListTicketingDestinations(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// The secret never reaches JSON (store.TicketingDestination tags it
	// `-`), the same guarantee ListSIEMDestinations gives its own secret.
	dests, err := s.db.ListTicketingDestinations(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if dests == nil {
		dests = []store.TicketingDestination{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"destinations": dests})
}

// handlePutTicketingDestination creates or updates a webhook destination.
//
// Admin-only and audited, the exact reasoning handlePutSIEMDestination's own
// comment states: this is the one setting that decides where our servers
// connect outward to on a tenant's behalf.
func (s *Server) handlePutTicketingDestination(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req ticketingRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}

	dest, err := s.validateTicketing(req)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	dest.TenantID = p.TenantID
	// As with SIEM: switching a destination on is the paid part; saving it
	// off is how a downgraded workspace pauses what it has.
	if dest.Enabled && !s.requireFeature(w, r, p, billing.FeatureTicketing) {
		return
	}

	if req.Secret != "" {
		if s.sealer == nil {
			writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
			return
		}
		sealed, err := s.sealer.Seal(r.Context(), []byte(req.Secret))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		dest.SecretSealed = sealed
	}

	saved, err := s.db.PutTicketingDestination(r.Context(), dest, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "ticketing.configure", "ticketing_destination", saved.Name, map[string]any{
		"url": saved.URL, "enabled": saved.Enabled, "signed": len(dest.SecretSealed) > 0,
		"auto_file_ticket": saved.AutoFileTicket,
	})
	writeJSON(w, r, http.StatusOK, saved)
}

func (s *Server) handleDeleteTicketingDestination(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	name := r.PathValue("name")
	if err := s.db.DeleteTicketingDestination(r.Context(), p.TenantID, name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "ticketing.delete", "ticketing_destination", name, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": name})
}

type createTicketRequest struct {
	// Destination names which configured webhook to use. Optional only when
	// the tenant has exactly one -- see handleCreateTicket.
	Destination string `json:"destination,omitempty"`
}

// handleCreateTicket sends one incident to a tenant's configured ticketing
// webhook.
//
// Gated the same as a live device query (investigatorOr403): filing a
// ticket is triage work available to any role but auditor, not a fleet
// configuration change.
func (s *Server) handleCreateTicket(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	if !s.requireFeature(w, r, p, billing.FeatureTicketing) {
		return
	}

	incidentID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}

	var req createTicketRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed body")
			return
		}
	}

	incident, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	// Raising a ticket for a case is opening it: the ticket names the real
	// user, and with pseudonyms on that is recorded as a reveal.
	s.revealOnOpen(r, p, incidentID, "ticket")

	dests, err := s.db.ListTicketingDestinations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var enabled []store.TicketingDestination
	for _, d := range dests {
		if d.Enabled {
			enabled = append(enabled, d)
		}
	}

	dest, err := pickTicketingDestination(enabled, req.Destination)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	td := ticketing.Destination{Name: dest.Name, URL: dest.URL, Reach: s.siemReach}
	if len(dest.SecretSealed) > 0 {
		// Fail closed, the same way siem.Forwarder's own destination() does: a
		// destination configured with a signing secret must never go out
		// unsigned just because this server happens to be running without a
		// sealer. The old `&& s.sealer != nil` guard here silently dropped the
		// secret instead, so a receiver expecting an HMAC got a request with
		// none.
		if s.sealer == nil {
			s.fail(w, r, fmt.Errorf("ticketing: no sealer configured"))
			return
		}
		secret, err := s.sealer.Open(r.Context(), dest.SecretSealed)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		td.Secret = secret
	}

	ticket := ticketing.Ticket{
		TenantSlug: tenant.Slug, IncidentID: incident.ID, Severity: incident.Severity,
		Status: incident.Status, RiskScore: incident.RiskScore, Channel: incident.Channel,
		ActorUser:  incident.UserRef,
		Summary:    ticketing.Summarize(incident.Severity, incident.EventCount, incident.Channel),
		EventCount: incident.EventCount,
		FirstSeen:  incident.FirstSeen, LastSeen: incident.LastSeen, RequestedBy: p.Email,
	}

	sendErr := ticketing.CreateTicket(r.Context(), td, ticket)

	s.auditOn(r, p, "incident.ticket_created", "incident", incidentID.String(), map[string]any{
		"destination": dest.Name, "ok": sendErr == nil,
	})

	if sendErr != nil {
		_ = s.db.RecordTicketingFailure(r.Context(), p.TenantID, dest.ID, sendErr.Error())
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": sendErr.Error()})
		return
	}
	_ = s.db.RecordTicketingSuccess(r.Context(), p.TenantID, dest.ID)
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "destination": dest.Name})
}

// pickTicketingDestination resolves which configured destination a ticket
// goes to. Explicit when named; only implicit when there is exactly one
// enabled destination to be implicit about -- with two or more configured
// (a tenant running Jira for one team and ServiceNow for another, the
// reason multiple named destinations exist at all), silently guessing which
// one a bare click meant would file the ticket somewhere the analyst did
// not choose.
func pickTicketingDestination(enabled []store.TicketingDestination, name string) (store.TicketingDestination, error) {
	if name != "" {
		for _, d := range enabled {
			if d.Name == name {
				return d, nil
			}
		}
		return store.TicketingDestination{}, fmt.Errorf("no enabled ticketing destination named %q", name)
	}
	switch len(enabled) {
	case 0:
		return store.TicketingDestination{}, fmt.Errorf("no ticketing destination is configured")
	case 1:
		return enabled[0], nil
	default:
		return store.TicketingDestination{}, fmt.Errorf("more than one ticketing destination is configured; specify which one")
	}
}

// validateTicketing checks a destination before it is stored, the same
// "fail in the form, not from a last-error field ten minutes later"
// reasoning validateSIEM's own comment states.
func (s *Server) validateTicketing(req ticketingRequest) (store.TicketingDestination, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !ticketingNameRe.MatchString(name) {
		return store.TicketingDestination{}, fmt.Errorf("name must be 2-63 characters of a-z, 0-9, _ or -")
	}

	d := store.TicketingDestination{Name: name, URL: strings.TrimSpace(req.URL), Enabled: true}
	if req.Enabled != nil {
		d.Enabled = *req.Enabled
	}
	if req.AutoFileTicket != nil {
		d.AutoFileTicket = *req.AutoFileTicket
	}

	u, err := url.Parse(d.URL)
	if err != nil || u.Host == "" {
		return store.TicketingDestination{}, fmt.Errorf("url is not a URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && s.siemReach == siem.ReachPrivate) {
		return store.TicketingDestination{}, fmt.Errorf("url must be https")
	}
	if err := s.siemAddrOK(u.Hostname()); err != nil {
		return store.TicketingDestination{}, err
	}
	return d, nil
}
