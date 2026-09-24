package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dlp/internal/server/mailer"
	"github.com/dataspace-security/dlp/internal/server/metrics"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/siem"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/ticketing"
)

// EscalationSweepInterval is how often the check runs. SLA windows are
// measured in hours (see store.slaDuration), so this runs far more often
// than the quarantine sweep's -- a "high" incident's four-hour SLA should
// not sit unescalated for most of an hour after it breaches.
const EscalationSweepInterval = 5 * time.Minute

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
func RunEscalationSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, mail mailer.Sender, baseURL string, sealer pki.Sealer, reach siem.Reach) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(EscalationSweepInterval)
	defer ticker.Stop()

	// Run once at startup rather than waiting out the first interval, so a
	// restart does not delay the signal.
	escalationSweepOnce(ctx, db, log, reg, mail, baseURL, sealer, reach)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			escalationSweepOnce(ctx, db, log, reg, mail, baseURL, sealer, reach)
		}
	}
}

func escalationSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, mail mailer.Sender, baseURL string, sealer pki.Sealer, reach siem.Reach) {
	now := time.Now()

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
		if mail != nil && inc.AssignedEmail != "" {
			if err := notifyAssignee(ctx, mail, baseURL, inc); err != nil {
				// Best-effort, the same as every other notification this
				// codebase sends: a relay outage must not stop the sweep from
				// marking the next incident, and the escalation itself already
				// happened and is visible in the console regardless of whether
				// this email lands.
				log.Warn("escalation email failed", "incident", inc.ID, "err", err)
			}
		}
		autoFileTickets(ctx, db, log, inc, sealer, reach)
	}
}

// autoFileTickets files a ticket to every destination the escalated
// incident's tenant has opted into auto_file_ticket for.
//
// Best-effort per destination, the same reasoning notifyAssignee's own
// failure handling states: one destination's outage must not stop the sweep
// from moving to the next incident, or from trying this tenant's other
// destinations. Health (RecordTicketingSuccess/RecordTicketingFailure) is
// recorded exactly as handleCreateTicket already does, so the console's
// destination health reads the same regardless of whether a human or the
// sweep filed the ticket.
func autoFileTickets(ctx context.Context, db *store.DB, log *slog.Logger, inc store.EscalatedIncident, sealer pki.Sealer, reach siem.Reach) {
	dests, err := db.ListTicketingDestinations(ctx, inc.TenantID)
	if err != nil {
		log.Warn("auto-file ticket: list destinations failed", "incident", inc.ID, "err", err)
		return
	}

	var due []store.TicketingDestination
	for _, d := range dests {
		if d.Enabled && d.AutoFileTicket {
			due = append(due, d)
		}
	}
	if len(due) == 0 {
		return
	}

	full, err := db.GetIncident(ctx, inc.TenantID, inc.ID)
	if err != nil {
		log.Warn("auto-file ticket: load incident failed", "incident", inc.ID, "err", err)
		return
	}
	tenant, err := db.GetTenant(ctx, inc.TenantID)
	if err != nil {
		log.Warn("auto-file ticket: load tenant failed", "incident", inc.ID, "err", err)
		return
	}

	ticket := ticketing.Ticket{
		TenantSlug: tenant.Slug, IncidentID: full.ID, Severity: full.Severity,
		Status: full.Status, RiskScore: full.RiskScore, Channel: full.Channel,
		ActorUser:   full.UserRef,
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
				log.Warn("auto-file ticket: no sealer configured", "incident", inc.ID, "destination", dest.Name)
				continue
			}
			secret, err := sealer.Open(ctx, dest.SecretSealed)
			if err != nil {
				log.Warn("auto-file ticket: unseal secret failed", "incident", inc.ID, "destination", dest.Name, "err", err)
				continue
			}
			td.Secret = secret
		}

		if err := ticketing.CreateTicket(ctx, td, ticket); err != nil {
			_ = db.RecordTicketingFailure(ctx, inc.TenantID, dest.ID, err.Error())
			log.Warn("auto-file ticket failed", "incident", inc.ID, "destination", dest.Name, "err", err)
			continue
		}
		_ = db.RecordTicketingSuccess(ctx, inc.TenantID, dest.ID)
	}
}

func notifyAssignee(ctx context.Context, mail mailer.Sender, baseURL string, inc store.EscalatedIncident) error {
	subject := fmt.Sprintf("SLA breached: %s incident assigned to you", inc.Severity)

	who := inc.UserRef
	if who == "" {
		who = "an unnamed user"
	}
	channel := inc.Channel
	if channel == "" {
		channel = "an unspecified channel"
	}

	body := fmt.Sprintf(
		"An incident assigned to you has passed its response deadline.\n\n"+
			"Severity: %s\n"+
			"Channel: %s\n"+
			"User: %s\n"+
			"Incident ID: %s\n",
		inc.Severity, channel, who, inc.ID)
	if baseURL != "" {
		body += fmt.Sprintf("\nReview it: %s/incidents\n", baseURL)
	}
	body += "\nThis is an automated notice from Dataspace DLP's SLA escalation sweep."

	return mail.Send(ctx, inc.AssignedEmail, subject, body)
}
