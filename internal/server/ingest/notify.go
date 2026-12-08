package ingest

import (
	"context"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// noteIngestSaturated tells operators once an hour that batches are being
// refused. The events stay on the agent and retry; the alert is the part
// that was only a counter.
func (s *Service) noteIngestSaturated(ctx context.Context, tenantID uuid.UUID) {
	if s.notifier == nil || s.db == nil {
		return
	}
	key := s.now().UTC().Format("2006-01-02T15")
	claimed, err := s.db.ClaimNotification(ctx, tenantID, "ingest_saturated", key)
	if err != nil || !claimed {
		return
	}
	s.notifier.Emit(ctx, tenantID, notify.IngestSaturated, notify.Payload{
		Title: "Event ingest is over its cap",
		Body:  "Batches are being refused and kept on the devices until this workspace is back under its cap. Nothing was discarded.",
		Link:  "/activity",
	})
}

// WithNotifier makes an incident that opens at high or critical risk
// announce itself through the notification fan-out. Returns the service
// for chaining at construction; nil leaves ingest silent, the same
// "not configured" state every optional dependency here has.
func (s *Service) WithNotifier(n *notify.Service) *Service {
	s.notifier = n
	return s
}

// announceIncident emits incident.critical (risk 80 or above) or
// incident.high (60 to 79) for an incident this event opened or reopened.
// Only on open: a further event on an already-open incident is the same
// investigation and does not re-page anyone.
//
// What goes in the notice is the rule internal/server/notify states: who,
// which device, which channel, the risk band. The event's object path,
// matches and evidence are deliberately not read here.
func (s *Service) announceIncident(ctx context.Context, tenantID uuid.UUID, ev store.IncomingEvent, res store.IngestResult) {
	if s.notifier == nil {
		return
	}
	// Critical by score, or because an administrator marked the policy that
	// produced it critical: a rule written as "this must wake somebody" should
	// not stay quiet because the event happened to score 71.
	// The score escalates only where the administrator did not say less: a
	// policy marked low or medium is a deliberate "do not wake anyone", and
	// a page titled critical whose body says "low severity" contradicts
	// itself.
	kind, title := notify.IncidentHigh, "High incident opened"
	statedBelowHigh := ev.Severity == "low" || ev.Severity == "medium" || ev.Severity == "info"
	if ev.Severity == "critical" || (res.RiskScore >= 80 && !statedBelowHigh) {
		kind, title = notify.IncidentCritical, "Critical incident opened"
	}
	if res.Reopened {
		title = title[:len(title)-len("opened")] + "reopened"
	}
	host := s.db.DeviceHostname(ctx, tenantID, ev.DeviceID)
	severity := ev.Severity
	if severity == "" {
		severity = "medium"
	}
	s.notifier.Emit(ctx, tenantID, kind, notify.Payload{
		Title: title,
		Body: fmt.Sprintf("%s. Risk %s (%d), %s severity.",
			notify.DescribeSubject(s.notifier.Who(ctx, tenantID, ev.ActorUser), ev.Channel, host), notify.RiskBand(res.RiskScore), res.RiskScore, severity),
		Link: incidentLink(res),
	})
}

// incidentLink opens the incident the event opened or reopened.
func incidentLink(res store.IngestResult) string {
	if res.IncidentID == nil {
		return notify.IncidentLink(uuid.Nil)
	}
	return notify.IncidentLink(*res.IncidentID)
}
