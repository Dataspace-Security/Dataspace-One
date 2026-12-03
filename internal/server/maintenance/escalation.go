package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/ticketing"
	"github.com/google/uuid"
)

// EscalationSweepInterval is how often the check runs. SLA windows are
// measured in hours (see store.slaDuration), so this runs far more often
// than the quarantine sweep's -- a "high" incident's four-hour SLA should
// not sit unescalated for most of an hour after it breaches.
const EscalationSweepInterval = 5 * time.Minute

// TicketingPlanAllows, when set, says whether a tenant's plan includes
// ticketing; auto-filing skips the tenants it refuses. Nil files for every
// tenant -- the private edition, and tests that do not care. Set once at
// startup, before the sweep runs.
var TicketingPlanAllows func(context.Context, uuid.UUID) bool

// RunEscalationSweep marks overdue incidents escalated until ctx ends,
// emails whoever is assigned to one, and files a ticket to any destination a
// tenant has opted in with auto_file_ticket.
//
// mail is nil-safe -- the same "not configured" state every optional service
// in this codebase already uses (api.Options.Mailer, s.oidc == nil) -- for a
// deployment with no SMTP relay set. baseURL, similarly, may be empty; the
// notification still sends, just without a link back into the console.
// sealer is nil-safe the same way: a deployment with no KEK configured skips
// auto-filing to any destination with a signed secret (fail closed, the same
// as handleCreateTicket) rather than sending a ticket unsigned.
func RunEscalationSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, mail mailer.Sender, baseURL string, sealer pki.Sealer, reach siem.Reach, notifier *notify.Service) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(EscalationSweepInterval)
	defer ticker.Stop()

	// Run once at startup rather than waiting out the first interval, so a
	// restart does not delay the signal.
	escalationSweepOnce(ctx, db, log, reg, mail, baseURL, sealer, reach, notifier)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			escalationSweepOnce(ctx, db, log, reg, mail, baseURL, sealer, reach, notifier)
		}
	}
}

func escalationSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, mail mailer.Sender, baseURL string, sealer pki.Sealer, reach siem.Reach, notifier *notify.Service) {
	now := time.Now()
	ctx = context.WithValue(ctx, passStartedKey{}, now)

	// filedThisPass dedupes across the two triggers below, not within
	// either one -- EscalateOverdueIncidents and MarkRiskThresholdBreached
	// are each already idempotent on their own (their own null-guarded
	// column stops a second sweep from re-touching the same incident), but
	// nothing stopped the *same* incident, overdue on its SLA and already
	// above its tenant's risk threshold at once, from being returned by
	// both in one pass and filed twice. A code-review pass caught this
	// before it shipped: it is a real double-ticket bug, not a hypothetical
	// one, since a high-severity, high-risk-score incident is exactly the
	// case both triggers are built to catch.
	filedThisPass := map[uuid.UUID]bool{}

	escalated, err := db.EscalateOverdueIncidents(ctx, now)
	reg.WorkerPass("escalation", err)
	if err != nil {
		log.Warn("escalation sweep failed", "err", err)
		return
	}
	if len(escalated) > 0 {
		// Worth a log line at info: a large number here is itself the incident.
		log.Info("incidents escalated", "count", len(escalated))
	}

	for _, inc := range escalated {
		subject, body := slaBreachEmail(withShownUser(ctx, db, sealer, inc), baseURL)
		if mail != nil && inc.AssignedEmail != "" {
			if err := mail.Send(ctx, inc.AssignedEmail, subject, body); err != nil {
				// Best-effort, the same as every other notification this
				// codebase sends: a relay outage must not stop the sweep from
				// marking the next incident, and the escalation itself already
				// happened and is visible in the console regardless of whether
				// this email lands.
				log.Warn("escalation email failed", "incident", inc.ID, "err", err)
			}
		}
		notifyEscalationContacts(ctx, db, mail, log, inc.TenantID, inc.ID, subject, body)
		notifyOverdue(ctx, notifier, inc)
		fileTicketOnce(ctx, db, log, filedThisPass, inc.TenantID, inc.ID, sealer, reach)
	}

	riskBreached(ctx, db, log, reg, filedThisPass, mail, baseURL, sealer, reach)
	secretTicket(ctx, db, log, reg, filedThisPass, mail, baseURL, sealer, reach, notifier)
}

// riskBreached is the SOAR-playbooks gap's second trigger, next to SLA
// breach, for the two actions this product takes: file a ticket, and -- since
// 0046_escalation_contacts.sql -- notify a tenant's configured escalation
// contacts. docs/features/05-incident-response-risk.md's own comment named
// both as the remaining, previously-unbuilt half of this gap.
//
// Still no per-assignee email here, unlike the SLA path above:
// EscalatedIncident carries an assignee to notify because SLA breach is
// per-incident-owner news; a risk score crossing a tenant-wide threshold is
// not that kind of "yours to answer for" event, and inventing an assignee
// for it would be exactly the overclaim this codebase's own
// compliance-probe discipline exists to refuse elsewhere. A tenant-configured
// contact is not invented, though -- it is named by the tenant for exactly
// this purpose, so it gets the notice an assignee would have.
func riskBreached(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, filedThisPass map[uuid.UUID]bool, mail mailer.Sender, baseURL string, sealer pki.Sealer, reach siem.Reach) {
	breached, err := db.MarkRiskThresholdBreached(ctx)
	reg.WorkerPass("risk_threshold", err)
	if err != nil {
		log.Warn("risk threshold sweep failed", "err", err)
		return
	}
	if len(breached) > 0 {
		log.Info("incidents crossed their tenant's risk ticket threshold", "count", len(breached))
	}
	for _, b := range breached {
		if mail != nil {
			if full, err := db.GetIncident(ctx, b.TenantID, b.ID); err != nil {
				log.Warn("risk threshold email: load incident failed", "incident", b.ID, "err", err)
			} else {
				full.UserRef = shownUser(ctx, db, sealer, b.TenantID, b.ID, full.UserRef)
				subject, body := riskBreachEmail(full, baseURL)
				notifyEscalationContacts(ctx, db, mail, log, b.TenantID, b.ID, subject, body)
			}
		}
		fileTicketOnce(ctx, db, log, filedThisPass, b.TenantID, b.ID, sealer, reach)
	}
}

// secretTicket files one webhook ticket when an open incident has a
// secret-shaped detector match, and tells the tenant's escalation contacts
// and the notification inbox. The ticket is skipped when this same pass
// already filed one. The notice is not skipped. It does not run the
// escalated playbooks. A later pass does not repeat any of this until the
// incident is reopened.
func secretTicket(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, filedThisPass map[uuid.UUID]bool, mail mailer.Sender, baseURL string, sealer pki.Sealer, reach siem.Reach, notifier *notify.Service) {
	marked, err := db.MarkSecretTickets(ctx)
	reg.WorkerPass("secret_ticket", err)
	if err != nil {
		log.Warn("secret ticket sweep failed", "err", err)
		return
	}
	if len(marked) > 0 {
		log.Info("incidents with a secret-shaped match", "count", len(marked))
	}
	for _, b := range marked {
		notifier.Emit(ctx, b.TenantID, notify.IncidentSecretMatch, notify.Payload{
			Title: "Secret-shaped match",
			Body:  "An open incident has a secret-shaped detector match. The matched text is not in this notice. Whether the key is still live is unknown.",
			Link:  notify.IncidentLink(b.ID),
		})
		if mail != nil {
			if full, err := db.GetIncident(ctx, b.TenantID, b.ID); err != nil {
				log.Warn("secret ticket email: load incident failed", "incident", b.ID, "err", err)
			} else {
				full.UserRef = shownUser(ctx, db, sealer, b.TenantID, b.ID, full.UserRef)
				subject, body := secretTicketEmail(full, baseURL)
				notifyEscalationContacts(ctx, db, mail, log, b.TenantID, b.ID, subject, body)
			}
		}
		if filedThisPass[b.ID] {
			continue
		}
		filedThisPass[b.ID] = true
		autoFileTickets(ctx, db, log, b.TenantID, b.ID, sealer, reach)
	}
}

func secretTicketEmail(full store.Incident, baseURL string) (subject, body string) {
	subject = fmt.Sprintf("Secret-shaped match: %s incident", full.Severity)
	who := full.UserRef
	if who == "" {
		who = "an unnamed user"
	}
	channel := full.Channel
	if channel == "" {
		channel = "an unspecified channel"
	}
	body = fmt.Sprintf(
		"An open incident has a secret-shaped detector match. The matched text is not in this notice. Whether the key is still live is unknown.\n\n"+
			"Severity: %s\n"+
			"Risk score: %d\n"+
			"Channel: %s\n"+
			"User: %s\n"+
			"Incident ID: %s\n",
		full.Severity, full.RiskScore, channel, who, full.ID)
	if baseURL != "" {
		body += fmt.Sprintf("\nReview it: %s/incidents\n", baseURL)
	}
	body += "\nThis is an automated notice from DSS ONE. It is not a missed-deadline notice."
	return subject, body
}

// notifyEscalationContacts emails every address a tenant has configured for
// escalation notices, beyond whatever assignee-specific email a trigger
// already sent. Best-effort per address, the same reasoning
// autoFileTickets' own per-destination handling already gives: one bad
// address or a relay outage must not stop the sweep, or stop this tenant's
// other contacts from being notified.
func notifyEscalationContacts(ctx context.Context, db *store.DB, mail mailer.Sender, log *slog.Logger, tenantID, incidentID uuid.UUID, subject, body string) {
	if mail == nil {
		return
	}
	contacts, err := db.EscalationContacts(ctx, tenantID)
	if err != nil {
		log.Warn("escalation contacts: load failed", "incident", incidentID, "err", err)
		return
	}
	for _, to := range contacts {
		if err := mail.Send(ctx, to, subject, body); err != nil {
			log.Warn("escalation contact email failed", "incident", incidentID, "to", to, "err", err)
		}
	}
}

// fileTicketOnce is autoFileTickets guarded against filing twice for the
// same incident within one sweep pass -- see filedThisPass's own comment in
// escalationSweepOnce for why that guard exists at all.
func fileTicketOnce(ctx context.Context, db *store.DB, log *slog.Logger, filedThisPass map[uuid.UUID]bool, tenantID, incidentID uuid.UUID, sealer pki.Sealer, reach siem.Reach) {
	if filedThisPass[incidentID] {
		return
	}
	filedThisPass[incidentID] = true
	// The automation worker (internal/server/automation) runs the tenant's
	// "escalated" playbooks and files to native ServiceNow and Jira
	// destinations. Keyed by the pass, so an incident escalated by both
	// triggers in one pass runs its playbooks once.
	if err := db.EnqueueIncidentAutomation(ctx, tenantID, incidentID, store.TriggerEscalated,
		fmt.Sprintf("escalated:%d", passStarted(ctx).Unix())); err != nil {
		log.Warn("escalation: queue automation failed", "incident", incidentID, "err", err)
	}
	autoFileTickets(ctx, db, log, tenantID, incidentID, sealer, reach)
}

// autoFileTickets files a ticket to every destination the incident's tenant
// has opted into auto_file_ticket for. Trigger-agnostic by design -- it
// takes just a tenant and an incident id, not a trigger-specific shape like
// EscalatedIncident, because both the SLA-breach and risk-threshold
// triggers above call it for the identical action and neither has anything
// else this function needs; a shared helper keyed to one trigger's own
// struct would have made the second trigger reach into fields that mean
// something different for it (an EscalatedIncident's AssignedEmail, say).
//
// Best-effort per destination, the same reasoning notifyAssignee's own
// failure handling states: one destination's outage must not stop the sweep
// from moving to the next incident, or from trying this tenant's other
// destinations. Health (RecordTicketingSuccess/RecordTicketingFailure) is
// recorded exactly as handleCreateTicket already does, so the console's
// destination health reads the same regardless of whether a human or the
// sweep filed the ticket.
func autoFileTickets(ctx context.Context, db *store.DB, log *slog.Logger, tenantID, incidentID uuid.UUID, sealer pki.Sealer, reach siem.Reach) {
	if TicketingPlanAllows != nil && !TicketingPlanAllows(ctx, tenantID) {
		// The destination is kept and the console says why it is quiet; the
		// incident is still escalated and its people still told.
		return
	}
	dests, err := db.ListTicketingDestinations(ctx, tenantID)
	if err != nil {
		log.Warn("auto-file ticket: list destinations failed", "incident", incidentID, "err", err)
		return
	}

	var due []store.TicketingDestination
	for _, d := range dests {
		// Webhook destinations only. A native ServiceNow or Jira
		// destination is filed by the automation worker from the queue row
		// written above, which records the external key and makes the
		// record exactly once.
		if d.Enabled && d.AutoFileTicket && (d.Kind == "" || d.Kind == ticketing.KindWebhook) {
			due = append(due, d)
		}
	}
	if len(due) == 0 {
		return
	}

	full, err := db.GetIncident(ctx, tenantID, incidentID)
	if err != nil {
		log.Warn("auto-file ticket: load incident failed", "incident", incidentID, "err", err)
		return
	}
	tenant, err := db.GetTenant(ctx, tenantID)
	if err != nil {
		log.Warn("auto-file ticket: load tenant failed", "incident", incidentID, "err", err)
		return
	}

	ticket := ticketing.Ticket{
		TenantSlug: tenant.Slug, IncidentID: full.ID, Severity: full.Severity,
		Status: full.Status, RiskScore: full.RiskScore, Channel: full.Channel,
		ActorUser:   shownUser(ctx, db, sealer, tenantID, incidentID, full.UserRef),
		Summary:     ticketing.Summarize(full.Severity, full.EventCount, full.Channel),
		EventCount:  full.EventCount,
		FirstSeen:   full.FirstSeen,
		LastSeen:    full.LastSeen,
		RequestedBy: "system:escalation-sweep",
	}

	for _, dest := range due {
		td := ticketing.Destination{Name: dest.Name, URL: dest.URL, Reach: reach}
		if len(dest.SecretSealed) > 0 {
			// Fail closed, the same as handleCreateTicket: a destination
			// configured with a signing secret must never go out unsigned
			// just because this replica has no sealer.
			if sealer == nil {
				log.Warn("auto-file ticket: no sealer configured", "incident", incidentID, "destination", dest.Name)
				continue
			}
			secret, err := sealer.Open(ctx, dest.SecretSealed)
			if err != nil {
				log.Warn("auto-file ticket: unseal secret failed", "incident", incidentID, "destination", dest.Name, "err", err)
				continue
			}
			td.Secret = secret
		}

		sent := ticket
		if dest.IncludeRealName {
			// The destination's own switch (0221): real names on its
			// tickets even while the workspace shows pseudonyms.
			sent.ActorUser = full.UserRef
		}
		if err := ticketing.CreateTicket(ctx, td, sent); err != nil {
			_ = db.RecordTicketingFailure(ctx, tenantID, dest.ID, err.Error())
			log.Warn("auto-file ticket failed", "incident", incidentID, "destination", dest.Name, "err", err)
			continue
		}
		_ = db.RecordTicketingSuccess(ctx, tenantID, dest.ID)
	}
}

// slaBreachEmail builds the SLA-breach notice sent both to an incident's own
// assignee and to the tenant's configured escalation contacts -- one body,
// shared, since the fact being reported ("this incident missed its response
// deadline") is the same regardless of who reads it.
func slaBreachEmail(inc store.EscalatedIncident, baseURL string) (subject, body string) {
	subject = fmt.Sprintf("SLA breached: %s incident", inc.Severity)

	who := inc.UserRef
	if who == "" {
		who = "an unnamed user"
	}
	channel := inc.Channel
	if channel == "" {
		channel = "an unspecified channel"
	}
	assignee := inc.AssignedEmail
	if assignee == "" {
		assignee = "nobody"
	}

	body = fmt.Sprintf(
		"An incident has passed its response deadline.\n\n"+
			"Severity: %s\n"+
			"Channel: %s\n"+
			"User: %s\n"+
			"Assigned to: %s\n"+
			"Incident ID: %s\n",
		inc.Severity, channel, who, assignee, inc.ID)
	if baseURL != "" {
		body += fmt.Sprintf("\nReview it: %s/incidents\n", baseURL)
	}
	body += "\nThis is an automated notice from DSS ONE's SLA escalation sweep."
	return subject, body
}

// riskBreachEmail builds the notice sent to a tenant's configured
// escalation contacts when an incident crosses the tenant's own
// risk_ticket_threshold -- the risk-threshold trigger's counterpart to
// slaBreachEmail, built from the full incident since RiskThresholdBreach
// itself carries only an id.
func riskBreachEmail(full store.Incident, baseURL string) (subject, body string) {
	subject = fmt.Sprintf("Risk threshold crossed: %s incident", full.Severity)

	who := full.UserRef
	if who == "" {
		who = "an unnamed user"
	}
	channel := full.Channel
	if channel == "" {
		channel = "an unspecified channel"
	}

	body = fmt.Sprintf(
		"An incident's risk score has crossed this tenant's configured threshold.\n\n"+
			"Severity: %s\n"+
			"Risk score: %d\n"+
			"Channel: %s\n"+
			"User: %s\n"+
			"Incident ID: %s\n",
		full.Severity, full.RiskScore, channel, who, full.ID)
	if baseURL != "" {
		body += fmt.Sprintf("\nReview it: %s/incidents\n", baseURL)
	}
	body += "\nThis is an automated notice from DSS ONE's risk-threshold sweep."
	return subject, body
}

// notifyOverdue is the SLA-breach trigger's notification: incident.overdue
// to everyone whose preference is on, through the same fan-out every other
// event uses (internal/server/notify). The assignee's own email above
// predates this and stays -- it is the one notice that goes regardless of
// preference, since the incident is theirs to answer for. notifier is
// nil-safe, the same convention mail follows here.
func notifyOverdue(ctx context.Context, notifier *notify.Service, inc store.EscalatedIncident) {
	assignee := inc.AssignedEmail
	if assignee == "" {
		assignee = "nobody"
	}
	notifier.Emit(ctx, inc.TenantID, notify.IncidentOverdue, notify.Payload{
		Title: "Incident past SLA",
		Body: fmt.Sprintf("A %s-severity incident is open past its response deadline: %s. Assigned to %s.",
			inc.Severity, notify.DescribeSubject(notifier.Who(ctx, inc.TenantID, inc.UserRef), inc.Channel, ""), assignee),
		Link: notify.IncidentLink(inc.ID),
	})
}

type passStartedKey struct{}

// passStarted is when the current sweep pass began: one key for every
// incident a pass escalates.
func passStarted(ctx context.Context) time.Time {
	if t, ok := ctx.Value(passStartedKey{}).(time.Time); ok {
		return t
	}
	return time.Now()
}
