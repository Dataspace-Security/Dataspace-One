// Package automation acts on incidents and findings on the tenant's behalf:
// native ServiceNow and Jira tickets (created, linked, and read back),
// response playbooks, and clean-up tasks sent to the owner of a file that
// discovery found.
//
// # When it runs
//
// Ingest and the escalation sweep each write one row to
// incident_automation_queue when an incident opens (or reopens) or
// escalates. A worker here drains the queue -- never ingest itself, whose
// latency is an endpoint waiting on an acknowledgement, and whose failure
// must never be "Jira was slow". The queue row is claimed with a lease, so
// replicas split the work, and every action is idempotent on its own key:
// one external record per incident per destination (incident_tickets), one
// run per playbook per trigger occurrence (playbook_runs). A retried row
// finds the work already done.
//
// # What leaves
//
// Tickets and playbook notices carry an incident's summary and masked
// evidence -- detector names and counts -- never a file's contents or a
// matched value, and name the user as the tenant's pseudonym setting shows
// them (a pseudonym until a case is opened). Clean-up emails go to the
// file's owner about their own file and carry its path and the kinds of
// data found, never what was found.
package automation

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// Tuning.
const (
	// QueueInterval is how often the outbox is checked. A ticket or a page
	// a few seconds after the incident opens is what a SOC expects.
	QueueInterval = 10 * time.Second
	// SyncInterval is how often native tickets are read back. Minutes: a
	// record closed in ServiceNow does not need to close here the same
	// second, and polling is the whole cost of the integration's far side.
	SyncInterval = 5 * time.Minute
	// SyncBatch bounds the records read per destination per pass.
	SyncBatch = 50

	queueLease   = 2 * time.Minute
	queueBatch   = 25
	maxAttempts  = 5
	callDeadline = 45 * time.Second
)

// Options assemble a Service. Only DB is required.
type Options struct {
	DB       *store.DB
	Sealer   pki.Sealer
	Reach    siem.Reach
	Notify   *notify.Service
	Webhooks *webhooks.Service
	Mailer   mailer.Sender
	// BaseURL is the console's public address, for links in tickets and
	// emails; empty leaves them out.
	BaseURL string
	Log     *slog.Logger
	Now     func() time.Time
	// TicketingAllows, when set, says whether a tenant's plan includes
	// ticketing; automatic records are skipped for one that does not. Nil
	// allows every tenant (the private edition).
	TicketingAllows func(context.Context, uuid.UUID) bool
}

// Service is the automation worker and the shared actions the console API
// calls (file a ticket now, send a clean-up link).
type Service struct {
	db       *store.DB
	sealer   pki.Sealer
	reach    siem.Reach
	notifier *notify.Service
	hooks    *webhooks.Service
	mail     mailer.Sender
	baseURL  string
	log      *slog.Logger
	now      func() time.Time
	people   *people.Resolver
	allows   func(context.Context, uuid.UUID) bool
	// workflows receives the incident triggers (PRD 18); nil sends none.
	workflows *Workflows
}

// SetWorkflows connects the workflow engine, so each incident the outbox
// hands this worker also fires incident_created or incident_changed. Call
// before Run.
func (s *Service) SetWorkflows(w *Workflows) { s.workflows = w }

// New builds a Service.
func New(o Options) *Service {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{
		db: o.DB, sealer: o.Sealer, reach: o.Reach, notifier: o.Notify, hooks: o.Webhooks,
		mail: o.Mailer, baseURL: trimSlash(o.BaseURL), log: o.Log, now: o.Now,
		people: people.NewResolver(o.DB, o.Sealer), allows: o.TicketingAllows,
	}
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

// link makes a console path absolute, or "" with no base URL.
func (s *Service) link(path string) string {
	if s.baseURL == "" {
		return ""
	}
	return s.baseURL + path
}

// Run drains the outbox and reads tickets back until ctx ends. Safe on
// every replica: outbox rows are claimed with a lease, and the status poll
// is idempotent (a resolve is applied once, marked on the ticket row).
func (s *Service) Run(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	queue := time.NewTicker(QueueInterval)
	defer queue.Stop()
	sync := time.NewTicker(SyncInterval)
	defer sync.Stop()
	for {
		for s.ProcessDue(ctx) == queueBatch {
			// A full batch: drain before sleeping.
		}
		select {
		case <-ctx.Done():
			return
		case <-queue.C:
		case <-sync.C:
			if err := s.SyncTickets(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("ticket status sync failed", "err", err)
			}
		}
	}
}

// ProcessDue handles one batch of outbox rows and returns how many it
// claimed.
func (s *Service) ProcessDue(ctx context.Context) int {
	jobs, err := s.db.ClaimIncidentAutomation(ctx, queueLease, queueBatch)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("automation: claim", "err", err)
		}
		return 0
	}
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		err := s.handle(ctx, job)
		switch {
		case err == nil:
			if ferr := s.db.FinishIncidentAutomation(ctx, job.TenantID, job.ID); ferr != nil {
				s.log.Error("automation: finish failed; the job stays leased until retry",
					"incident", job.IncidentID, "err", ferr)
			}
		case job.Attempts >= maxAttempts:
			s.log.Warn("automation: giving up on an incident", "incident", job.IncidentID,
				"trigger", job.Trigger, "attempts", job.Attempts, "err", err)
			detail, _ := json.Marshal(map[string]any{
				"trigger": job.Trigger, "attempts": job.Attempts, "error": err.Error(),
			})
			if _, aerr := s.db.AppendAudit(ctx, store.AuditEntry{
				TenantID:   job.TenantID,
				Action:     "automation.gave_up",
				TargetType: "incident",
				TargetID:   job.IncidentID.String(),
				Detail:     detail,
				Result:     "failed",
			}); aerr != nil {
				s.log.Error("automation: could not audit a give-up", "incident", job.IncidentID, "err", aerr)
			}
			if ferr := s.db.FinishIncidentAutomation(ctx, job.TenantID, job.ID); ferr != nil {
				s.log.Error("automation: could not retire a given-up job", "incident", job.IncidentID, "err", ferr)
			}
		default:
			s.log.Warn("automation: will retry", "incident", job.IncidentID, "err", err)
			if rerr := s.db.RetryIncidentAutomation(ctx, job.TenantID, job.ID, err.Error(),
				time.Duration(job.Attempts)*time.Minute); rerr != nil {
				s.log.Error("automation: retry schedule failed", "incident", job.IncidentID, "err", rerr)
			}
		}
	}
	return len(jobs)
}

// handle is one incident's trigger: native records first (a playbook step
// for the same destination then finds the record made), then playbooks.
// An error is a failure to read or record -- a retry can fix it. A step
// that fails against someone else's service is recorded on the run, not
// returned, because retrying it would also repeat the steps that worked.
func (s *Service) handle(ctx context.Context, job store.AutomationJob) error {
	inc, err := s.db.GetIncident(ctx, job.TenantID, job.IncidentID)
	if err != nil {
		if errors.Is(err, errNoRows) {
			return nil // deleted (retention) before its turn came
		}
		return err
	}
	if err := s.autoCreate(ctx, job.TenantID, inc, job.Trigger); err != nil {
		return err
	}
	if err := s.runPlaybooks(ctx, job, inc); err != nil {
		return err
	}
	// Workflows last, and only once playbooks succeeded: a retried job
	// fires again with the same event id, which starts nothing twice.
	s.fireIncident(ctx, job, inc)
	return nil
}

// fireIncident starts the incident workflows for one outbox job: an
// incident opened (or reopened) is incident_created, an escalation is
// incident_changed.
func (s *Service) fireIncident(ctx context.Context, job store.AutomationJob, inc store.Incident) {
	if s.workflows == nil {
		return
	}
	trigger, change := TriggerIncidentCreated, ""
	if job.Trigger == store.TriggerEscalated {
		trigger, change = TriggerIncidentChanged, "escalated"
	}
	fields := map[string]any{
		"event_id":    "incident:" + inc.ID.String() + ":" + job.Trigger + ":" + job.TriggerKey,
		"incident_id": inc.ID.String(), "severity": inc.Severity, "risk_score": inc.RiskScore,
		"channel": inc.Channel, "hostname": inc.Hostname, "status": inc.Status,
	}
	if inc.PolicyID != nil {
		fields["policy_id"] = inc.PolicyID.String()
	}
	if inc.DeviceID != nil {
		fields["device_id"] = inc.DeviceID.String()
	}
	if change != "" {
		fields["change"] = change
	}
	s.workflows.Fire(ctx, job.TenantID, trigger, fields)
}

// shownUser is how an automatic notice names the incident's user: as
// recorded, or the pseudonym while the tenant shows pseudonyms and nobody
// has opened the case. A setting that cannot be read hides the user.
func (s *Service) shownUser(ctx context.Context, tenantID, incidentID uuid.UUID, ref string) string {
	view, err := s.people.ForTenant(ctx, tenantID)
	if err != nil {
		view = people.Opaque()
	}
	if !view.Pseudonymous() {
		return ref
	}
	revealed, err := s.db.RevealedIncidents(ctx, tenantID, []uuid.UUID{incidentID})
	if err != nil {
		revealed = nil
	}
	shown, _ := view.User(ref, revealed[incidentID])
	return shown
}

func (s *Service) audit(ctx context.Context, tenantID uuid.UUID, action, targetType, target string, detail map[string]any) {
	raw, err := marshalDetail(detail)
	if err != nil {
		return
	}
	if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenantID, OccurredAt: s.now().UTC(), Action: action,
		TargetType: targetType, TargetID: target, Detail: raw,
	}); err != nil {
		s.log.Warn("automation: audit", "action", action, "err", err)
	}
}

// severityRank orders severities for "at or above" filters.
func severityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return 0
}
