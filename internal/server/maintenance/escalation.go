package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dlp/internal/server/mailer"
	"github.com/dataspace-security/dlp/internal/server/metrics"
	"github.com/dataspace-security/dlp/internal/server/store"
)

// EscalationSweepInterval is how often the check runs. SLA windows are
// measured in hours (see store.slaDuration), so this runs far more often
// than the quarantine sweep's -- a "high" incident's four-hour SLA should
// not sit unescalated for most of an hour after it breaches.
const EscalationSweepInterval = 5 * time.Minute

// RunEscalationSweep marks overdue incidents escalated until ctx ends, and
// emails whoever is assigned to one.
//
// mail is nil-safe -- the same "not configured" state every optional service
// in this codebase already uses (api.Options.Mailer, s.oidc == nil) -- for a
// deployment with no SMTP relay set. baseURL, similarly, may be empty; the
// notification still sends, just without a link back into the console.
func RunEscalationSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, mail mailer.Sender, baseURL string) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(EscalationSweepInterval)
	defer ticker.Stop()

	// Run once at startup rather than waiting out the first interval, so a
	// restart does not delay the signal.
	escalationSweepOnce(ctx, db, log, reg, mail, baseURL)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			escalationSweepOnce(ctx, db, log, reg, mail, baseURL)
		}
	}
}

func escalationSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry, mail mailer.Sender, baseURL string) {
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

	if mail == nil {
		return
	}
	for _, inc := range escalated {
		// Nobody to notify. Escalation still ran -- the dashboard and incidents
		// list both show it -- this just has no owner's inbox to reach yet.
		if inc.AssignedEmail == "" {
			continue
		}
		if err := notifyAssignee(ctx, mail, baseURL, inc); err != nil {
			// Best-effort, the same as every other notification this codebase
			// sends: a relay outage must not stop the sweep from marking the
			// next incident, and the escalation itself already happened and is
			// visible in the console regardless of whether this email lands.
			log.Warn("escalation email failed", "incident", inc.ID, "err", err)
		}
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
