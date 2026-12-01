package agent

import (
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// The install decision is a pure function of the signed delivery policy, the
// local state and the clock, so every rule below is proved by a table test
// without a machine, a window or a prompt.
//
// The rules:
//
//   - ADMIN trigger: installs regardless of admin_only or earlier deferrals. It
//     still waits for the maintenance window unless the admin asked to ignore it
//     AND the deployment allows ignoring it (Policy.IgnoreWindows). A request
//     that has to wait is remembered and executed when the window opens.
//   - USER trigger ("Install now"): only if the deployment is not admin_only and
//     the deadline (if any) has not passed.
//   - DEFER: only if not admin_only, a deadline exists and has not passed. The
//     new time is min(now + step, deadline), so a deferral can NEVER reach past
//     the deadline.
//   - DEADLINE: once the deadline has passed the target installs by itself, but
//     only inside the maintenance window, and never prompts again.
//   - REBOOT: never => never reboot; in_window => only inside the window;
//     at_deadline => only at or after the deadline.

// TriggerKind says what is asking for an install.
type TriggerKind string

const (
	TriggerAdmin    TriggerKind = "admin"
	TriggerUser     TriggerKind = "user"
	TriggerDefer    TriggerKind = "defer" // a user deferral, not an install
	TriggerDeadline TriggerKind = "deadline"
)

// Trigger is one request to act on a staged target.
type Trigger struct {
	Kind TriggerKind
	// IgnoreWindow is the admin's request to install outside the window; it
	// counts only if the signed policy also allows it.
	IgnoreWindow bool
}

// Action is the outcome of decide.
type Action int

const (
	// ActWait: nothing to do now (outside the window, before the deadline...).
	ActWait Action = iota
	// ActInstall: run the install now.
	ActInstall
	// ActDefer: postpone to DeferUntil.
	ActDefer
	// ActRefuse: the trigger is not allowed by policy.
	ActRefuse
)

// Decision is decide's answer.
type Decision struct {
	Action     Action
	DeferUntil time.Time
	Reason     string
}

// DefaultDeferStep applies when a ticket carries no step.
const DefaultDeferStep = 240 * time.Minute

func deferStep(p protocol.DeliveryPolicy) time.Duration {
	if p.DeferStepMinutes > 0 {
		return time.Duration(p.DeferStepMinutes) * time.Minute
	}
	return DefaultDeferStep
}

func pastDeadline(p protocol.DeliveryPolicy, now time.Time) bool {
	return p.DeadlineAt != nil && !now.Before(*p.DeadlineAt)
}

func inWindow(p protocol.DeliveryPolicy, now time.Time) bool {
	local := now.UTC()
	if tz := strings.TrimSpace(p.WindowTimezone); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			local = now.In(loc)
		}
	}
	if len(p.WindowDays) > 0 {
		day := strings.ToLower(local.Weekday().String()[:3])
		matched := false
		for _, d := range p.WindowDays {
			if strings.EqualFold(strings.TrimSpace(d), day) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if p.WindowStart == "" {
		return true
	}
	cur := local.Format("15:04")
	if p.WindowStart <= p.WindowEnd {
		return cur >= p.WindowStart && cur < p.WindowEnd
	}
	return cur >= p.WindowStart || cur < p.WindowEnd
}

// decide applies the rules to one trigger. It never reads the clock or the
// disk.
func decide(p protocol.DeliveryPolicy, now time.Time, trig Trigger) Decision {
	switch trig.Kind {
	case TriggerAdmin:
		if (trig.IgnoreWindow && p.IgnoreWindows) || inWindow(p, now) {
			return Decision{Action: ActInstall}
		}
		return Decision{Action: ActWait, Reason: "outside the maintenance window; the install starts when it opens"}

	case TriggerUser:
		if p.AdminOnly {
			return Decision{Action: ActRefuse, Reason: "this deployment can only be installed by an administrator"}
		}
		if pastDeadline(p, now) {
			return Decision{Action: ActRefuse, Reason: "the deadline has passed; the install runs automatically in the next maintenance window"}
		}
		return Decision{Action: ActInstall}

	case TriggerDefer:
		switch {
		case p.AdminOnly:
			return Decision{Action: ActRefuse, Reason: "this deployment cannot be deferred by the user"}
		case p.DeadlineAt == nil:
			return Decision{Action: ActRefuse, Reason: "a deployment without a deadline cannot be deferred"}
		case pastDeadline(p, now):
			return Decision{Action: ActRefuse, Reason: "the deadline has passed; it cannot be deferred"}
		}
		until := now.Add(deferStep(p))
		if until.After(*p.DeadlineAt) {
			until = *p.DeadlineAt
		}
		return Decision{Action: ActDefer, DeferUntil: until}

	case TriggerDeadline:
		if !pastDeadline(p, now) {
			return Decision{Action: ActWait}
		}
		if inWindow(p, now) {
			return Decision{Action: ActInstall}
		}
		return Decision{Action: ActWait, Reason: "deadline passed; waiting for the maintenance window"}
	}
	return Decision{Action: ActRefuse, Reason: "unknown trigger"}
}

// rebootAllowed applies the ticket's reboot policy. Platform.Reboot is called
// only when it returns true.
func rebootAllowed(p protocol.DeliveryPolicy, now time.Time) bool {
	if p.RestartForbidden {
		return false
	}
	switch p.RebootPolicy {
	case protocol.RebootInWindow:
		return inWindow(p, now)
	case protocol.RebootAtDeadline:
		return pastDeadline(p, now)
	}
	return false // never, or unset
}

// promptDue reports whether the end user should be asked now. The user is asked
// at most once per defer step: at the first moment the target is staged, then
// again once the deferral they chose has run out, and, if they did not answer,
// not before another full step has passed. Never for an admin-only deployment
// and never after the deadline (the install is automatic by then).
func promptDue(p protocol.DeliveryPolicy, s StageState, now time.Time) bool {
	if p.AdminOnly || pastDeadline(p, now) {
		return false
	}
	if s.State != TargetStaged && s.State != TargetDeferred {
		return false
	}
	due := s.DeferredUntil
	if due.IsZero() {
		due = s.StagedAt
	}
	if !s.PromptedAt.IsZero() {
		if next := s.PromptedAt.Add(deferStep(p)); next.After(due) {
			due = next
		}
	}
	return !now.Before(due)
}
