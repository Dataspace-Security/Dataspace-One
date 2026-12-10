package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/automation"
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

	// Native destinations (0111): the kind, its settings, and when it
	// opens a record by itself. Secret is then the credential -- the
	// ServiceNow password or OAuth client secret, the Jira API token or
	// personal access token.
	Kind              string          `json:"kind,omitempty"`
	Config            json.RawMessage `json:"config,omitempty"`
	AutoCreate        *bool           `json:"auto_create,omitempty"`
	MinSeverity       string          `json:"min_severity,omitempty"`
	MinRisk           *int            `json:"min_risk,omitempty"`
	OnExternalResolve string          `json:"on_external_resolve,omitempty"`
	ResolveAs         string          `json:"resolve_as,omitempty"`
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
	// gaps-p8 (GC6): an integration change may need a second person.
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "ticketing.put", nil, nil, "save a ticketing destination") {
		return
	}

	var req ticketingRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}

	// A client that predates native kinds (or a toggle that resends only
	// what it changes) leaves these out. Left out means "as stored", not
	// "reset": a re-save must not turn a Jira destination into a webhook
	// and drop its token.
	if stored, err := s.db.TicketingDestinationByName(r.Context(), p.TenantID,
		strings.ToLower(strings.TrimSpace(req.Name))); err == nil {
		if req.Kind == "" {
			req.Kind = stored.Kind
		}
		if len(req.Config) == 0 && req.Kind == stored.Kind {
			req.Config = stored.Config
		}
		if req.AutoCreate == nil {
			req.AutoCreate = &stored.AutoCreate
		}
		if req.MinSeverity == "" {
			req.MinSeverity = stored.MinSeverity
		}
		if req.MinRisk == nil {
			req.MinRisk = &stored.MinRisk
		}
		if req.OnExternalResolve == "" {
			req.OnExternalResolve = stored.OnExternalResolve
		}
		if req.ResolveAs == "" {
			req.ResolveAs = stored.ResolveAs
		}
	}

	dest, err := s.validateTicketing(req)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, integrationMessage(err))
		return
	}

	dest.TenantID = p.TenantID
	// As with SIEM: switching a destination on is the paid part; saving it
	// off is how a downgraded workspace pauses what it has.
	if dest.Enabled && !s.requireFeature(w, r, p, billing.FeatureTicketing) {
		return
	}

	// A native destination cannot work without its credential. A re-save
	// may leave it out (the stored one is kept) unless the kind changed.
	if ticketing.Native(dest.Kind) && req.Secret == "" {
		stored, err := s.db.TicketingDestinationByName(r.Context(), p.TenantID, dest.Name)
		if err != nil || len(stored.SecretSealed) == 0 || stored.Kind != dest.Kind {
			writeError(w, r, http.StatusBadRequest, credentialHint(dest.Kind))
			return
		}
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

	// The URL and settings are in the audit entry; the credential never is.
	s.auditOn(r, p, "ticketing.configure", "ticketing_destination", saved.Name, map[string]any{
		"url": saved.URL, "enabled": saved.Enabled, "signed": len(dest.SecretSealed) > 0,
		"auto_file_ticket": saved.AutoFileTicket, "kind": saved.Kind,
		"auto_create": saved.AutoCreate, "min_severity": saved.MinSeverity, "min_risk": saved.MinRisk,
		"on_external_resolve": saved.OnExternalResolve,
	})
	writeJSON(w, r, http.StatusOK, saved)
}

func (s *Server) handleDeleteTicketingDestination(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	name := r.PathValue("name")
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "ticketing.delete",
		map[string]string{"name": name}, []byte{}, "remove ticketing destination "+name) {
		return
	}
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
		writeError(w, r, http.StatusBadRequest, integrationMessage(err))
		return
	}

	if ticketing.Native(dest.Kind) {
		s.createNativeTicket(w, r, p, incidentID, dest)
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
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": integrationMessage(sendErr)})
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

	d.Kind = strings.TrimSpace(req.Kind)
	if d.Kind == "" {
		d.Kind = ticketing.KindWebhook
	}
	if !ticketing.ValidKind(d.Kind) {
		return store.TicketingDestination{}, fmt.Errorf("kind must be one of webhook, servicenow, jira_cloud, jira_dc, freshservice, zendesk")
	}
	cfg, err := ticketing.ParseConfig(d.Kind, req.Config)
	if err != nil {
		return store.TicketingDestination{}, err
	}
	d.Config = cfg
	if req.AutoCreate != nil {
		d.AutoCreate = *req.AutoCreate
	}
	if d.AutoCreate && !ticketing.Native(d.Kind) {
		return store.TicketingDestination{}, fmt.Errorf("opening a record for every new incident needs a ServiceNow, Jira, Freshservice or Zendesk destination; a webhook can file on escalation (auto_file_ticket)")
	}
	d.MinSeverity = strings.TrimSpace(req.MinSeverity)
	if d.MinSeverity == "" {
		d.MinSeverity = "high"
	}
	switch d.MinSeverity {
	case "low", "medium", "high", "critical":
	default:
		return store.TicketingDestination{}, fmt.Errorf("min_severity must be low, medium, high or critical")
	}
	if req.MinRisk != nil {
		if *req.MinRisk < 0 || *req.MinRisk > 100 {
			return store.TicketingDestination{}, fmt.Errorf("min_risk must be between 0 and 100")
		}
		d.MinRisk = *req.MinRisk
	}
	d.OnExternalResolve = strings.TrimSpace(req.OnExternalResolve)
	if d.OnExternalResolve == "" {
		d.OnExternalResolve = "annotate"
	}
	if d.OnExternalResolve != "annotate" && d.OnExternalResolve != "resolve" {
		return store.TicketingDestination{}, fmt.Errorf("on_external_resolve must be annotate or resolve")
	}
	d.ResolveAs = strings.TrimSpace(req.ResolveAs)
	if d.ResolveAs == "" {
		d.ResolveAs = "true_positive"
	}
	if !validResolutions[d.ResolveAs] {
		return store.TicketingDestination{}, fmt.Errorf("resolve_as must be true_positive, false_positive or accepted_risk")
	}

	u, err := url.Parse(d.URL)
	if err != nil || u.Host == "" {
		return store.TicketingDestination{}, fmt.Errorf("url is not a URL")
	}
	if u.User != nil {
		return store.TicketingDestination{}, fmt.Errorf("url must not carry credentials; put them in the credential field")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && s.siemReach == siem.ReachPrivate) {
		return store.TicketingDestination{}, fmt.Errorf("url must be https")
	}
	if err := s.siemAddrOK(u.Hostname()); err != nil {
		return store.TicketingDestination{}, err
	}
	return d, nil
}

// credentialHint names what a native destination's credential is.
func credentialHint(kind string) string {
	switch kind {
	case ticketing.KindServiceNow:
		return "a ServiceNow destination needs its credential: the integration user's password, or the OAuth client secret"
	case ticketing.KindJiraCloud:
		return "a Jira Cloud destination needs an API token (id.atlassian.com, Security, API tokens)"
	case ticketing.KindJiraDC:
		return "a Jira Data Center destination needs a personal access token"
	case ticketing.KindFreshservice:
		return "a Freshservice destination needs an agent's API key (Profile settings, Your API Key)"
	case ticketing.KindZendesk:
		return "a Zendesk destination needs an API token (Admin Center, Apps and integrations, Zendesk API)"
	}
	return "this destination needs its credential"
}

// createNativeTicket files an incident to a ServiceNow or Jira destination
// for an analyst, or reports the record it already has there.
func (s *Server) createNativeTicket(w http.ResponseWriter, r *http.Request, p tenancy.Principal, incidentID uuid.UUID, dest store.TicketingDestination) {
	row, created, err := s.automation.FileTicket(r.Context(), p.TenantID, incidentID, dest,
		automation.SourceAnalyst, &p.UserID, p.Email)
	if errors.Is(err, store.ErrIncidentNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	s.auditOn(r, p, "incident.ticket_created", "incident", incidentID.String(), map[string]any{
		"destination": dest.Name, "kind": dest.Kind, "ok": err == nil,
		"external_key": row.ExternalKey, "existing": err == nil && !created,
	})
	if err != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "destination": dest.Name, "error": integrationMessage(err)})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok": true, "destination": dest.Name, "existing": !created,
		"external_key": row.ExternalKey, "external_url": row.ExternalURL, "ticket": row,
	})
}
