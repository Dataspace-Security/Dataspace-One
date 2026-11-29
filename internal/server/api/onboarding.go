package api

import (
	"fmt"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// First-run onboarding: the welcome checklist the console shows a new tenant.
//
// Every step is derived from what the tenant has actually done -- a device
// that checked in, a bundle that was published, an event that arrived -- so
// progress is never a flag somebody ticked and can never say "done" about
// something that was undone. The only stored state is per-user dismissal;
// see 0057_onboarding.sql.

// onboardingStep is one row of the checklist.
type onboardingStep struct {
	ID   string `json:"id"`
	Done bool   `json:"done"`
	// Detail is the one-line fact behind Done, in words the console shows
	// as-is: "1 of 2 devices has checked in", "monitor mode".
	Detail string `json:"detail"`
	// Optional steps are reported but do not hold Complete back. Enforcement
	// is the example: monitor mode is the default and the right place for a
	// new tenant to stay until it has read what a policy would have stopped.
	Optional bool `json:"optional,omitempty"`
}

type onboardingResponse struct {
	// Complete is every required step done. Dismissed is this user's own
	// choice, not the tenant's; the console offers the checklist when it is
	// neither complete nor dismissed.
	Complete    bool             `json:"complete"`
	Dismissed   bool             `json:"dismissed"`
	DismissedAt *time.Time       `json:"dismissed_at,omitempty"`
	Mode        string           `json:"mode"`
	Steps       []onboardingStep `json:"steps"`
}

// Step ids, in checklist order. The console's stepper follows this order,
// so it lives here rather than in both places.
const (
	stepInstallAgent    = "install_agent"
	stepPublishBundle   = "publish_bundle"
	stepFirstEvent      = "first_event"
	stepEnforcementMode = "enforcement_mode"
	stepInviteTeam      = "invite_team"
	stepSIEMOrTicketing = "siem_or_ticketing"
)

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// onboardingSteps turns the store's counts into the checklist.
func onboardingSteps(s store.OnboardingState) (steps []onboardingStep, mode string) {
	mode = "monitor"
	if s.DevicesEnforcing > 0 && !s.EnforcementDisabled {
		mode = "enforce"
	}

	install := onboardingStep{ID: stepInstallAgent, Done: s.DevicesCheckedIn > 0}
	switch {
	case s.DevicesEnrolled == 0:
		install.Detail = "No device has enrolled yet."
	case s.DevicesCheckedIn == 0:
		install.Detail = fmt.Sprintf("%s enrolled, none has checked in yet.",
			plural(s.DevicesEnrolled, "device", "devices"))
	default:
		install.Detail = fmt.Sprintf("%d of %s checked in.",
			s.DevicesCheckedIn, plural(s.DevicesEnrolled, "device has", "devices have"))
	}

	publish := onboardingStep{ID: stepPublishBundle, Done: s.BundleVersion > 0}
	switch {
	case s.BundleVersion == 0 && s.PoliciesEnabled == 0:
		publish.Detail = "No policy is enabled and nothing has been published."
	case s.BundleVersion == 0:
		publish.Detail = fmt.Sprintf("%s enabled, not published yet.",
			plural(s.PoliciesEnabled, "policy", "policies"))
	default:
		publish.Detail = fmt.Sprintf("Bundle v%d with %s; %s holding it.",
			s.BundleVersion, plural(s.BundlePolicyCount, "policy", "policies"),
			plural(s.DevicesOnBundle, "device", "devices"))
	}

	first := onboardingStep{ID: stepFirstEvent, Done: s.Events > 0}
	switch {
	case s.Events == 0:
		first.Detail = "No event has arrived yet."
	case s.Events >= store.EventCountCap:
		first.Detail = fmt.Sprintf("%d+ events recorded.", store.EventCountCap)
	default:
		first.Detail = fmt.Sprintf("%s recorded.", plural(s.Events, "event", "events"))
	}

	enforcement := onboardingStep{ID: stepEnforcementMode, Done: mode == "enforce", Optional: true}
	switch {
	case s.EnforcementDisabled:
		enforcement.Detail = "Monitor mode: the tenant kill switch is on."
	case s.DevicesEnforcing > 0:
		enforcement.Detail = fmt.Sprintf("Enforce mode on %s; %d monitoring.",
			plural(s.DevicesEnforcing, "device", "devices"), s.DevicesMonitoring)
	default:
		enforcement.Detail = "Monitor mode: every verdict is recorded, nothing is blocked."
	}

	invite := onboardingStep{ID: stepInviteTeam, Done: s.Users >= 2 || s.OpenInvitations > 0}
	switch {
	case s.OpenInvitations > 0:
		invite.Detail = fmt.Sprintf("%s, %s pending.",
			plural(s.Users, "console user", "console users"),
			plural(s.OpenInvitations, "invitation", "invitations"))
	case s.Users >= 2:
		invite.Detail = fmt.Sprintf("%s.", plural(s.Users, "console user", "console users"))
	default:
		invite.Detail = "You are the only console user."
	}

	integrations := onboardingStep{ID: stepSIEMOrTicketing, Optional: true,
		Done: s.SIEMDestinations+s.TicketingDestinations > 0}
	if integrations.Done {
		integrations.Detail = fmt.Sprintf("%s, %s.",
			plural(s.SIEMDestinations, "SIEM destination", "SIEM destinations"),
			plural(s.TicketingDestinations, "ticketing destination", "ticketing destinations"))
	} else {
		integrations.Detail = "No SIEM or ticketing destination configured."
	}

	return []onboardingStep{install, publish, first, enforcement, invite, integrations}, mode
}

// handleGetOnboarding reports the checklist.
//
// Readable by every role. The steps are facts about the tenant that every
// page already shows piecemeal -- device count, bundle version, event
// count -- and the console decides who is sent to the welcome page from the
// role it already holds. Only the dismissal is personal, and it is the
// caller's own.
func (s *Server) handleGetOnboarding(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	state, err := s.db.OnboardingState(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	steps, mode := onboardingSteps(state)
	// The welcome page's six rows (gaps-p3, GA1/GA2): the verified domain
	// and the workspace routes join the derived steps.
	count, first, at, err := s.db.VerifiedDomainSummary(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	routes, err := s.db.EnabledNotificationRoutes(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	steps = checklistSteps(steps, verifyDomainStep(count, first, at), alertsStep(routes))
	complete := true
	for _, st := range steps {
		if !st.Optional && !st.Done {
			complete = false
		}
	}

	writeJSON(w, r, http.StatusOK, onboardingResponse{
		Complete:    complete,
		Dismissed:   state.DismissedAt != nil,
		DismissedAt: state.DismissedAt,
		Mode:        mode,
		Steps:       steps,
	})
}

// handleDismissOnboarding records "not now" for the caller.
//
// Any role, because it only ever changes the caller's own row, and audited,
// because the welcome page is where a new tenant is told it is in monitor
// mode: if nobody ever reads that, the record of who skipped it is worth
// having.
func (s *Server) handleDismissOnboarding(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	at, err := s.db.DismissOnboarding(r.Context(), p.TenantID, p.UserID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "onboarding.dismiss", "user", p.UserID.String(), map[string]any{
		"dismissed_at": at,
	})

	writeJSON(w, r, http.StatusOK, map[string]any{
		"dismissed":    true,
		"dismissed_at": at,
	})
}

// handleRestoreOnboarding undoes the caller's "not now" (Welcome's "Show
// on Overview again"): before it, a skip could not be taken back in the
// UI. Same reasoning as the dismissal for any role and the audit row.
func (s *Server) handleRestoreOnboarding(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err := s.db.RestoreOnboarding(r.Context(), p.TenantID, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "onboarding.restore", "user", p.UserID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"dismissed": false})
}
