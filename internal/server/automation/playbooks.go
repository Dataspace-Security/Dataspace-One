package automation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// Response playbooks: a tenant's "when an incident matches, do these
// steps". Deliberately small -- conditions on severity, policy, channel and
// risk, and five kinds of step that act on the incident or tell someone
// about it. Nothing here touches a device: isolating a machine is a
// different kind of decision, with its own approvals, and does not belong
// in a rule that fires unattended.

// Step kinds.
const (
	StepNotify  = "notify"
	StepTicket  = "ticket"
	StepWebhook = "webhook"
	StepAssign  = "assign"
	StepTag     = "tag"
)

// MaxSteps bounds a playbook. A rule with more steps than this is a
// workflow engine, which this is not.
const MaxSteps = 10

// Step is one action. Exactly the field its type needs is set.
type Step struct {
	Type string `json:"type"`
	// RouteID is the notification route (Slack, Teams, PagerDuty, email,
	// webhook) a notify step sends to.
	RouteID *uuid.UUID `json:"route_id,omitempty"`
	// Destination names the ticketing destination a ticket step files to.
	Destination string `json:"destination,omitempty"`
	// EndpointID is the outbound webhook endpoint a webhook step calls.
	EndpointID *uuid.UUID `json:"endpoint_id,omitempty"`
	// UserID is the member an assign step gives the incident to.
	UserID *uuid.UUID `json:"user_id,omitempty"`
	// Tag is the label a tag step adds.
	Tag string `json:"tag,omitempty"`
}

var tagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9 _.:/-]{0,39}$`)

// deviceActions are refused by name, so the error says why rather than
// "unknown step".
var deviceActions = map[string]bool{
	"isolate": true, "quarantine": true, "lock": true, "wipe": true, "shutdown": true, "block_device": true,
}

// ParseSteps checks a playbook's steps and returns them normalised.
func ParseSteps(raw json.RawMessage) ([]Step, error) {
	var steps []Step
	if err := json.Unmarshal(raw, &steps); err != nil {
		return nil, errors.New("steps must be a list")
	}
	if len(steps) == 0 {
		return nil, errors.New("a playbook needs at least one step")
	}
	if len(steps) > MaxSteps {
		return nil, fmt.Errorf("a playbook has at most %d steps", MaxSteps)
	}
	for i := range steps {
		st := &steps[i]
		n := i + 1
		st.Type = strings.TrimSpace(st.Type)
		clean := Step{Type: st.Type}
		switch st.Type {
		case StepNotify:
			if st.RouteID == nil {
				return nil, fmt.Errorf("step %d: choose the channel to notify", n)
			}
			clean.RouteID = st.RouteID
		case StepTicket:
			clean.Destination = strings.TrimSpace(st.Destination)
			if clean.Destination == "" {
				return nil, fmt.Errorf("step %d: choose the ticketing destination", n)
			}
		case StepWebhook:
			if st.EndpointID == nil {
				return nil, fmt.Errorf("step %d: choose the webhook to call", n)
			}
			clean.EndpointID = st.EndpointID
		case StepAssign:
			if st.UserID == nil {
				return nil, fmt.Errorf("step %d: choose who to assign the incident to", n)
			}
			clean.UserID = st.UserID
		case StepTag:
			clean.Tag = strings.ToLower(strings.TrimSpace(st.Tag))
			if !tagRe.MatchString(clean.Tag) {
				return nil, fmt.Errorf("step %d: a tag is 1-40 lowercase letters, digits, space or _ . : / -", n)
			}
		default:
			if deviceActions[st.Type] {
				return nil, fmt.Errorf("step %d: device actions are not playbook steps", n)
			}
			return nil, fmt.Errorf("step %d: %q is not a step (notify, ticket, webhook, assign, tag)", n, st.Type)
		}
		*st = clean
	}
	return steps, nil
}

// Matches says whether a playbook runs for an incident on a trigger. Every
// condition must hold; an unset one holds for everything. A playbook with a
// device-group condition never matches here: use MatchesOnDevice, which is
// told the incident's device group.
func Matches(pb store.Playbook, inc store.Incident, trigger string) bool {
	return MatchesOnDevice(pb, inc, trigger, nil)
}

// MatchesOnDevice is Matches told the group of the incident's device (nil
// for none or unknown), for the device-group condition (0221, GC8).
func MatchesOnDevice(pb store.Playbook, inc store.Incident, trigger string, deviceGroup *uuid.UUID) bool {
	if !pb.Enabled || !slices.Contains(pb.Triggers, trigger) {
		return false
	}
	// "When an incident passes its SLA": the escalation sweep sets
	// escalated_at the first time the incident is still open past its SLA;
	// an escalation for the risk threshold alone leaves it unset.
	if pb.SLABreached && inc.EscalatedAt == nil {
		return false
	}
	if len(pb.DeviceGroupIDs) > 0 && (deviceGroup == nil || !slices.Contains(pb.DeviceGroupIDs, *deviceGroup)) {
		return false
	}
	if pb.MinSeverity != "" && severityRank(inc.Severity) < severityRank(pb.MinSeverity) {
		return false
	}
	if pb.MinRisk != nil && inc.RiskScore < *pb.MinRisk {
		return false
	}
	if len(pb.PolicyIDs) > 0 && (inc.PolicyID == nil || !slices.Contains(pb.PolicyIDs, *inc.PolicyID)) {
		return false
	}
	if len(pb.Channels) > 0 && !slices.Contains(pb.Channels, inc.Channel) {
		return false
	}
	return true
}

// StepResult is one step's outcome, as a run's history shows it.
type StepResult struct {
	Type   string `json:"type"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func (s *Service) runPlaybooks(ctx context.Context, job store.AutomationJob, inc store.Incident) error {
	pbs, err := s.db.ListPlaybooks(ctx, job.TenantID)
	if err != nil {
		return err
	}
	var deviceGroup *uuid.UUID
	if inc.DeviceID != nil {
		for _, pb := range pbs {
			if len(pb.DeviceGroupIDs) > 0 {
				g, err := s.db.DeviceGroupOf(ctx, job.TenantID, *inc.DeviceID)
				if err != nil && !errors.Is(err, errNoRows) {
					return err
				}
				deviceGroup = g
				break
			}
		}
	}
	for _, pb := range pbs {
		if !MatchesOnDevice(pb, inc, job.Trigger, deviceGroup) {
			continue
		}
		runID, claimed, err := s.db.ClaimPlaybookRun(ctx, job.TenantID, pb, inc.ID, job.Trigger, job.TriggerKey)
		if err != nil {
			return err
		}
		if !claimed {
			continue // already ran for this occurrence
		}
		results := s.runSteps(ctx, job, pb, inc)
		status := runStatus(results)
		raw, _ := json.Marshal(results)
		if err := s.db.FinishPlaybookRun(context.WithoutCancel(ctx), job.TenantID, runID, status, raw); err != nil {
			s.log.Warn("playbook: record run", "playbook", pb.Name, "err", err)
		}
		summary := make([]map[string]any, len(results))
		for i, r := range results {
			summary[i] = map[string]any{"type": r.Type, "ok": r.OK}
		}
		s.audit(ctx, job.TenantID, "playbook.run", "playbook", pb.ID.String(), map[string]any{
			"playbook": pb.Name, "incident_id": inc.ID.String(), "trigger": job.Trigger,
			"status": status, "steps": summary,
		})
	}
	return nil
}

func runStatus(results []StepResult) string {
	ok := 0
	for _, r := range results {
		if r.OK {
			ok++
		}
	}
	switch {
	case ok == len(results):
		return "ok"
	case ok == 0:
		return "failed"
	}
	return "partial"
}

// runSteps runs a playbook's steps in order. A failing step is recorded
// and the rest still run: a Slack outage must not stop the ticket.
func (s *Service) runSteps(ctx context.Context, job store.AutomationJob, pb store.Playbook, inc store.Incident) []StepResult {
	steps, err := ParseSteps(pb.Steps)
	if err != nil {
		return []StepResult{{Type: "playbook", Detail: "the playbook's steps no longer read: " + err.Error()}}
	}
	out := make([]StepResult, 0, len(steps))
	for _, st := range steps {
		detail, err := s.runStep(ctx, job, pb, inc, st)
		r := StepResult{Type: st.Type, OK: err == nil, Detail: detail}
		if err != nil {
			r.Detail = err.Error()
		}
		if len(r.Detail) > 300 {
			r.Detail = r.Detail[:300] + "…"
		}
		out = append(out, r)
	}
	return out
}

func (s *Service) runStep(ctx context.Context, job store.AutomationJob, pb store.Playbook, inc store.Incident, st Step) (string, error) {
	tenantID := job.TenantID
	switch st.Type {
	case StepNotify:
		if s.notifier == nil {
			return "", errors.New("notifications are not configured")
		}
		route, err := s.db.GetNotificationRoute(ctx, tenantID, *st.RouteID)
		if err != nil {
			return "", errors.New("the channel no longer exists")
		}
		kind := notify.IncidentHigh
		if inc.RiskScore >= 80 {
			kind = notify.IncidentCritical
		}
		verb := "opened"
		if job.Trigger == store.TriggerEscalated {
			verb = "escalated"
		}
		err = s.notifier.DeliverRoute(ctx, route, kind, notify.Payload{
			Title: fmt.Sprintf("%s: %s-severity incident %s", pb.Name, inc.Severity, verb),
			Body: fmt.Sprintf("%s. Risk %d.", notify.DescribeSubject(
				s.shownUser(ctx, tenantID, inc.ID, inc.UserRef), inc.Channel, inc.Hostname), inc.RiskScore),
			Link: notify.IncidentLink(inc.ID),
		})
		if err != nil {
			return "", err
		}
		return "sent to the " + route.Kind + " channel", nil

	case StepTicket:
		dest, err := s.db.TicketingDestinationByName(ctx, tenantID, st.Destination)
		if err != nil {
			return "", fmt.Errorf("no ticketing destination named %q", st.Destination)
		}
		if !dest.Enabled {
			return "", fmt.Errorf("the destination %s is switched off", dest.Name)
		}
		if s.allows != nil && !s.allows(ctx, tenantID) {
			return "", errors.New("ticketing is not on this workspace's plan")
		}
		row, created, err := s.FileTicket(ctx, tenantID, inc.ID, dest, SourcePlaybook, nil, "system:playbook "+pb.Name)
		if err != nil {
			return "", err
		}
		switch {
		case row.ExternalKey != "" && created:
			return "opened " + row.ExternalKey + " in " + dest.Name, nil
		case row.ExternalKey != "":
			return row.ExternalKey + " already open in " + dest.Name, nil
		case row.State == "pending":
			return "a record is already being created in " + dest.Name, nil
		}
		return "delivered to " + dest.Name, nil

	case StepWebhook:
		if s.hooks == nil {
			return "", errors.New("webhooks are not configured")
		}
		data := map[string]any{
			"playbook": pb.Name, "trigger": job.Trigger,
			"incident_id": inc.ID.String(), "channel": inc.Channel, "severity": inc.Severity,
			"risk_score": inc.RiskScore, "risk_band": string(risk.BandOf(inc.RiskScore)),
			"actor_user": s.shownUser(ctx, tenantID, inc.ID, inc.UserRef),
			"link":       s.hooks.Link(notify.IncidentLink(inc.ID)),
		}
		if inc.DeviceID != nil {
			data["device_id"] = inc.DeviceID.String()
		}
		if _, err := s.hooks.EmitTo(ctx, tenantID, *st.EndpointID, webhooks.EventPlaybookStep, data); err != nil {
			if webhooks.IsNotFound(err) {
				return "", errors.New("the webhook endpoint no longer exists")
			}
			return "", err
		}
		return "queued for delivery", nil

	case StepAssign:
		members, err := s.db.ListMembers(ctx, tenantID, false)
		if err != nil {
			return "", err
		}
		var who *store.Member
		for i := range members {
			if members[i].ID == *st.UserID {
				who = &members[i]
			}
		}
		if who == nil || who.Disabled {
			return "", errors.New("that member has been removed or disabled")
		}
		if inc.AssignedTo != nil {
			if *inc.AssignedTo == who.ID {
				return "already assigned to " + who.Email, nil
			}
			// An analyst's choice beats a rule's: a playbook assigns an
			// unowned incident, it does not take one away from someone.
			return "left with " + inc.AssignedEmail + ", who already owns it", nil
		}
		if err := s.db.AssignIncident(ctx, tenantID, inc.ID, &who.ID); err != nil {
			return "", err
		}
		s.notifier.Emit(ctx, tenantID, notify.IncidentAssigned, notify.Payload{
			Title:     "Incident assigned to you",
			Body:      fmt.Sprintf("The playbook %q assigned you a %s-severity incident.", pb.Name, inc.Severity),
			Link:      notify.IncidentLink(inc.ID),
			Recipient: &who.ID,
		})
		return "assigned to " + who.Email, nil

	case StepTag:
		if err := s.db.AddIncidentTagBySystem(ctx, tenantID, inc.ID, st.Tag); err != nil {
			return "", err
		}
		return "tagged " + st.Tag, nil
	}
	return "", fmt.Errorf("%q is not a step", st.Type)
}
