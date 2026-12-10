package automation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/ticketing"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var errNoRows = pgx.ErrNoRows

func marshalDetail(d map[string]any) (json.RawMessage, error) {
	if d == nil {
		return json.RawMessage(`{}`), nil
	}
	return json.Marshal(d)
}

// Ticket sources, as incident_tickets.source stores them.
const (
	SourceAnalyst    = "analyst"
	SourceAuto       = "auto"
	SourcePlaybook   = "playbook"
	SourceEscalation = "escalation"
)

// VendorName is a kind as a person reads it.
func VendorName(kind string) string {
	switch kind {
	case ticketing.KindServiceNow:
		return "ServiceNow"
	case ticketing.KindJiraCloud:
		return "Jira Cloud"
	case ticketing.KindJiraDC:
		return "Jira Data Center"
	case ticketing.KindFreshservice:
		return "Freshservice"
	case ticketing.KindZendesk:
		return "Zendesk"
	}
	return "Webhook"
}

// BuildTicket is what a destination receives for an incident: its summary
// and masked evidence, the user as shownUser names them.
func (s *Service) BuildTicket(ctx context.Context, tenantID uuid.UUID, inc store.Incident, requestedBy string) (ticketing.Ticket, error) {
	tenant, err := s.db.GetTenant(ctx, tenantID)
	if err != nil {
		return ticketing.Ticket{}, fmt.Errorf("load tenant: %w", err)
	}
	detectors, err := s.db.IncidentDetectorCounts(ctx, tenantID, inc.ID)
	if err != nil {
		return ticketing.Ticket{}, fmt.Errorf("load detector counts: %w", err)
	}
	return ticketing.Ticket{
		TenantSlug: tenant.Slug, IncidentID: inc.ID, Severity: inc.Severity,
		Status: inc.Status, RiskScore: inc.RiskScore, Channel: inc.Channel,
		ActorUser:  s.shownUser(ctx, tenantID, inc.ID, inc.UserRef),
		Summary:    ticketing.Summarize(inc.Severity, inc.EventCount, inc.Channel),
		EventCount: inc.EventCount, FirstSeen: inc.FirstSeen, LastSeen: inc.LastSeen,
		RequestedBy: requestedBy, Hostname: inc.Hostname, PolicyName: inc.PolicyName,
		Detectors: detectors, Link: s.link(notify.IncidentLink(inc.ID)),
	}, nil
}

// Destination opens a stored destination's credential for one call. Fails
// closed: a destination that has a credential never goes out without it.
func (s *Service) Destination(ctx context.Context, d store.TicketingDestination) (ticketing.Destination, error) {
	td := ticketing.Destination{Name: d.Name, URL: d.URL, Reach: s.reach, Kind: d.Kind, Config: d.Config}
	if len(d.SecretSealed) > 0 {
		if s.sealer == nil {
			return td, errors.New("ticketing: no key encryption key is configured to open the destination's credential")
		}
		secret, err := s.sealer.Open(ctx, d.SecretSealed)
		if err != nil {
			return td, fmt.Errorf("ticketing: open the destination's credential: %w", err)
		}
		td.Secret = secret
	} else if ticketing.Native(d.Kind) {
		return td, fmt.Errorf("ticketing: the %s destination %s has no credential", VendorName(d.Kind), d.Name)
	}
	return td, nil
}

// FileTicket makes the record for an incident in one destination.
//
// For a native destination the record is made once: a second call (an
// analyst's click after the destination's own auto-create, a playbook step
// after both) returns the existing record with created false. A failed
// attempt is kept on the incident and taken over by the next call, which is
// how "Retry" works. For a webhook destination every call delivers, as it
// always has, and the returned record is empty.
//
// Health is recorded on the destination exactly as an analyst's click
// records it, and an automatic record is audited and noted on the incident.
func (s *Service) FileTicket(ctx context.Context, tenantID, incidentID uuid.UUID, dest store.TicketingDestination,
	source string, by *uuid.UUID, requestedBy string) (store.IncidentTicket, bool, error) {

	ctx, cancel := context.WithTimeout(ctx, callDeadline)
	defer cancel()

	if !ticketing.Native(dest.Kind) {
		inc, err := s.db.GetIncident(ctx, tenantID, incidentID)
		if err != nil {
			return store.IncidentTicket{}, false, err
		}
		t, err := s.BuildTicket(ctx, tenantID, inc, requestedBy)
		if err != nil {
			return store.IncidentTicket{}, false, err
		}
		withRealName(&t, dest, inc)
		td, err := s.Destination(ctx, dest)
		if err == nil {
			_, err = ticketing.Open(ctx, td, t)
		}
		s.recordHealth(ctx, tenantID, dest.ID, err)
		return store.IncidentTicket{}, err == nil, err
	}

	row, claimed, err := s.db.ClaimIncidentTicket(ctx, tenantID, incidentID, dest, source, by)
	if err != nil || !claimed {
		return row, false, err
	}

	ref, sendErr := s.open(ctx, tenantID, incidentID, dest, requestedBy)
	if sendErr != nil {
		_ = s.db.FailIncidentTicket(context.WithoutCancel(ctx), tenantID, row.ID, sendErr.Error())
		s.recordHealth(context.WithoutCancel(ctx), tenantID, dest.ID, sendErr)
		row.State, row.LastError = "failed", sendErr.Error()
		if source != SourceAnalyst {
			s.audit(ctx, tenantID, "incident.ticket_created", "incident", incidentID.String(), map[string]any{
				"destination": dest.Name, "kind": dest.Kind, "via": source, "ok": false,
			})
		}
		return row, false, sendErr
	}
	done, err := s.db.CompleteIncidentTicket(context.WithoutCancel(ctx), tenantID, row.ID, ref.Key, ref.ID, ref.URL, ref.Status)
	if err != nil {
		// The record exists on the far side and this side failed to say so.
		// Leaving the row pending lets the claim go stale and a later call
		// make a second record; better that than none, and the log says why.
		s.log.Warn("ticketing: record made but not stored", "incident", incidentID, "key", ref.Key, "err", err)
		return row, false, err
	}
	s.recordHealth(ctx, tenantID, dest.ID, nil)
	_ = s.db.AddSystemIncidentNote(ctx, tenantID, incidentID, noteAuthor(dest),
		fmt.Sprintf("Opened %s %s in %s.", VendorName(dest.Kind), ref.Key, dest.Name))
	if source != SourceAnalyst {
		s.audit(ctx, tenantID, "incident.ticket_created", "incident", incidentID.String(), map[string]any{
			"destination": dest.Name, "kind": dest.Kind, "via": source, "ok": true, "external_key": ref.Key,
		})
	}
	return done, true, nil
}

func (s *Service) open(ctx context.Context, tenantID, incidentID uuid.UUID, dest store.TicketingDestination, requestedBy string) (ticketing.Ref, error) {
	inc, err := s.db.GetIncident(ctx, tenantID, incidentID)
	if err != nil {
		return ticketing.Ref{}, err
	}
	t, err := s.BuildTicket(ctx, tenantID, inc, requestedBy)
	if err != nil {
		return ticketing.Ref{}, err
	}
	withRealName(&t, dest, inc)
	td, err := s.Destination(ctx, dest)
	if err != nil {
		return ticketing.Ref{}, err
	}
	return ticketing.Open(ctx, td, t)
}

// withRealName puts the person's real name on a ticket bound for a
// destination whose include_real_name switch is on (0221, GC8). Otherwise
// the ticket keeps the name as the workspace's privacy setting shows it.
func withRealName(t *ticketing.Ticket, dest store.TicketingDestination, inc store.Incident) {
	if dest.IncludeRealName {
		t.ActorUser = inc.UserRef
	}
}

func (s *Service) recordHealth(ctx context.Context, tenantID, destID uuid.UUID, err error) {
	if err != nil {
		_ = s.db.RecordTicketingFailure(ctx, tenantID, destID, err.Error())
		return
	}
	_ = s.db.RecordTicketingSuccess(ctx, tenantID, destID)
}

func noteAuthor(d store.TicketingDestination) string {
	return VendorName(d.Kind) + " (" + d.Name + ")"
}

// MatchesDestination says whether an opening incident is one a destination
// auto-creates for.
func MatchesDestination(d store.TicketingDestination, inc store.Incident) bool {
	return d.Enabled && d.AutoCreate && ticketing.Native(d.Kind) &&
		severityRank(inc.Severity) >= severityRank(d.MinSeverity) && inc.RiskScore >= d.MinRisk
}

// autoCreate makes a record in every native destination that files for
// this trigger: on opening, those that auto-create for the incident's
// severity and risk; on escalation, those set to file on escalation
// (auto_file_ticket, which the escalation sweep delivers itself for webhook
// destinations). A destination's failure is recorded on it and on the
// incident; it is not an error here, since retrying would not fix the far
// side and the next destination still deserves its record.
func (s *Service) autoCreate(ctx context.Context, tenantID uuid.UUID, inc store.Incident, trigger string) error {
	dests, err := s.db.ListTicketingDestinations(ctx, tenantID)
	if err != nil {
		return err
	}
	source := SourceAuto
	var due []store.TicketingDestination
	for _, d := range dests {
		switch {
		case trigger == store.TriggerOpened && MatchesDestination(d, inc):
			due = append(due, d)
		case trigger == store.TriggerEscalated && d.Enabled && d.AutoFileTicket && ticketing.Native(d.Kind):
			due = append(due, d)
			source = SourceEscalation
		}
	}
	if len(due) == 0 {
		return nil
	}
	if s.allows != nil && !s.allows(ctx, tenantID) {
		return nil
	}
	for _, d := range due {
		if _, _, err := s.FileTicket(ctx, tenantID, inc.ID, d, source, nil, "system:"+source); err != nil {

			s.log.Warn("auto-create ticket failed", "incident", inc.ID, "destination", d.Name, "err", err)
		}
	}
	return nil
}

// --- Reading records back -------------------------------------------------------

// SyncTickets runs one status poll over every native destination.
func (s *Service) SyncTickets(ctx context.Context) error {
	dests, err := s.db.NativeTicketingDestinations(ctx)
	if err != nil {
		return err
	}
	for _, d := range dests {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s.allows != nil && !s.allows(ctx, d.TenantID) {
			continue
		}
		// Close there what was resolved here, before reading states back,
		// so a ticket this pass closed is not then read as "resolved there".
		if d.Enabled && d.CloseOnResolve {
			s.closeResolved(ctx, d)
		}
		if err := s.syncDestination(ctx, d); err != nil {
			_ = s.db.RecordTicketingSync(ctx, d.TenantID, d.ID, err.Error())
			s.log.Warn("ticket status read failed", "destination", d.Name, "kind", d.Kind, "err", err)
			continue
		}
		_ = s.db.RecordTicketingSync(ctx, d.TenantID, d.ID, "")
	}
	return nil
}

func (s *Service) syncDestination(ctx context.Context, d store.TicketingDestination) error {
	rows, err := s.db.OpenIncidentTicketsForSync(ctx, d.TenantID, d.ID, SyncBatch)
	if err != nil || len(rows) == 0 {
		return err
	}
	td, err := s.Destination(ctx, d)
	if err != nil {
		return err
	}
	refs := make([]ticketing.Ref, len(rows))
	for i, r := range rows {
		refs[i] = ticketing.Ref{Key: r.ExternalKey, ID: r.ExternalID, URL: r.ExternalURL}
	}
	cctx, cancel := context.WithTimeout(ctx, 2*callDeadline)
	defer cancel()
	states, err := ticketing.Status(cctx, td, refs)
	if err != nil {
		return err
	}
	for _, r := range rows {
		st, ok := states[r.ExternalID]
		if !ok {
			continue
		}
		if err := s.db.RecordIncidentTicketStatus(ctx, d.TenantID, r.ID, st.Status, st.Resolved); err != nil {
			return err
		}
		if st.Resolved {
			s.applyResolved(ctx, d, r, st)
		}
	}
	return nil
}

// applyResolved carries a record resolved on the far side back to its
// incident, once: a note always, and a resolve when the destination says
// so and the incident is still open. An incident an analyst already closed
// keeps the analyst's verdict.
func (s *Service) applyResolved(ctx context.Context, d store.TicketingDestination, r store.IncidentTicket, st ticketing.State) {
	first, err := s.db.MarkIncidentTicketApplied(ctx, d.TenantID, r.ID)
	if err != nil || !first {
		return
	}
	vendor := VendorName(d.Kind)
	note := fmt.Sprintf("%s %s was resolved there (status %q", vendor, r.ExternalKey, st.Status)
	if st.Resolution != "" {
		note += fmt.Sprintf(", resolution %q", st.Resolution)
	}
	note += ")."

	resolved := false
	if d.OnExternalResolve == "resolve" {
		resolved, err = s.db.ResolveIncidentBySystem(ctx, d.TenantID, r.IncidentID, d.ResolveAs)
		switch {
		case err != nil:
			s.log.Warn("ticket sync: resolve incident", "incident", r.IncidentID, "err", err)
			note += " DSS ONE could not resolve the incident; resolve it by hand."
		case resolved:
			note += fmt.Sprintf(" DSS ONE resolved this incident as %s.", strings.ReplaceAll(d.ResolveAs, "_", " "))
		default:
			note += " The incident was already resolved here and is left as it was."
		}
	}
	_ = s.db.AddSystemIncidentNote(ctx, d.TenantID, r.IncidentID, noteAuthor(d), note)

	detail := map[string]any{
		"destination": d.Name, "kind": d.Kind, "external_key": r.ExternalKey,
		"external_status": st.Status, "via": "ticket_sync",
	}
	if resolved {
		detail["resolution"] = d.ResolveAs
		s.audit(ctx, d.TenantID, "incident.resolve", "incident", r.IncidentID.String(), detail)
		s.hooks.Emit(ctx, d.TenantID, webhooks.EventIncidentResolved, map[string]any{
			"incident_id": r.IncidentID.String(), "resolution": d.ResolveAs,
			"resolved_by": noteAuthor(d), "link": s.hooks.Link("/incidents"),
		})
		return
	}
	s.audit(ctx, d.TenantID, "incident.ticket_resolved_externally", "incident", r.IncidentID.String(), detail)
}

// closeResolved closes, on the far side, every open ticket of d whose
// incident has been resolved here (close_on_resolve, 0221). Each close is
// noted on the incident and audited; a failure is kept on the ticket and
// tried again on the next pass.
func (s *Service) closeResolved(ctx context.Context, d store.TicketingDestination) {
	rows, err := s.db.IncidentTicketsToClose(ctx, d.TenantID, d.ID, SyncBatch)
	if err != nil || len(rows) == 0 {
		if err != nil {
			s.log.Warn("ticket close: list", "destination", d.Name, "err", err)
		}
		return
	}
	td, err := s.Destination(ctx, d)
	if err != nil {
		s.log.Warn("ticket close: destination", "destination", d.Name, "err", err)
		return
	}
	vendor := VendorName(d.Kind)
	for _, r := range rows {
		note := "Resolved in DSS ONE"
		if r.Resolution != "" {
			note += " as " + strings.ReplaceAll(r.Resolution, "_", " ")
		}
		note += "; DSS ONE closed this ticket because the destination is set to close tickets on resolve."
		cctx, cancel := context.WithTimeout(ctx, callDeadline)
		status, cerr := ticketing.Close(cctx, td, ticketing.Ref{Key: r.ExternalKey, ID: r.ExternalID, URL: r.ExternalURL}, note)
		cancel()
		if cerr != nil {
			_ = s.db.MarkIncidentTicketClosedThere(ctx, d.TenantID, r.ID, "", cerr.Error())
			s.log.Warn("ticket close failed", "destination", d.Name, "key", r.ExternalKey, "err", cerr)
			continue
		}
		if err := s.db.MarkIncidentTicketClosedThere(ctx, d.TenantID, r.ID, status, ""); err != nil {
			s.log.Warn("ticket close: record", "key", r.ExternalKey, "err", err)
			continue
		}
		_ = s.db.AddSystemIncidentNote(ctx, d.TenantID, r.IncidentID, noteAuthor(d),
			fmt.Sprintf("Closed %s %s there, because this incident was resolved here.", vendor, r.ExternalKey))
		s.audit(ctx, d.TenantID, "incident.ticket_closed_there", "incident", r.IncidentID.String(), map[string]any{
			"destination": d.Name, "kind": d.Kind, "external_key": r.ExternalKey, "external_status": status,
			"via": "close_on_resolve",
		})
	}
}
