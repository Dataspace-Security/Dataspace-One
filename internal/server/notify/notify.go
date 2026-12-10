// Package notify is the one place an event becomes a notification: a row in
// each recipient's feed (what the console's bell reads), an email on the
// person's own schedule, and a delivery to every workspace route that
// listens for the event kind.
//
// Callers -- the console API, ingest, the rollout promoter, the escalation
// sweep -- call Emit with a kind and a short payload and nothing else. They
// do not decide who hears about it or how; preferences, quiet hours and
// routes decide that here, so the rule for what a notification may contain
// is enforced in one file rather than at every call site.
//
// That rule: who, which device, which channel, the risk band and a link
// into the console. Never a file name, a matched value or evidence. A
// notification is read outside sign-in -- in a mail client, a Slack
// channel, a pager -- and the audit log already records that this product
// does not hand match evidence to anyone it has not authenticated.
package notify

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Kind names an event a person or a route can subscribe to. The string is
// what notification_preferences.kind and notification_routes.events store,
// so the check constraint in 0051_notifications.sql lists the same values.
type Kind string

const (
	IncidentAssigned  Kind = "incident.assigned"
	IncidentCritical  Kind = "incident.critical"
	IncidentHigh      Kind = "incident.high"
	ApprovalRequested Kind = "approval.requested"
	IncidentOverdue   Kind = "incident.overdue"
	// IncidentSecretMatch is an open incident whose event named a
	// secret-shaped detector. The matched text is never part of the notice.
	IncidentSecretMatch Kind = "incident.secret_match"
	RolloutHalted       Kind = "rollout.halted"
	EnforcementDisabled Kind = "enforcement.disabled"
	WeeklySummary       Kind = "weekly.summary"
	// BreakglassActivated and BreakglassEnded tell the owners that a
	// time-boxed elevation began or ended (0084 widens the preference check).
	BreakglassActivated Kind = "breakglass.activated"
	BreakglassEnded     Kind = "breakglass.ended"
	// BreakglassRequested: while the owner's two-person rule is on (0131), a
	// break-glass activation is queued and nothing is elevated until a
	// second, different, step-up-proven owner or admin approves it. Every
	// owner and administrator is told at the request, the moment that second
	// person is needed.
	BreakglassRequested Kind = "breakglass.requested"
	// DeviceCoverageGap is a device that newly stopped being fully protected:
	// extension gone quiet, set to enforce with nothing to block with, silent
	// past the tenant's limit (0098 widens the preference check).
	DeviceCoverageGap Kind = "device.coverage_gap"
	// DeviceUnmanagedFound is machines a discovery source named that have no
	// agent and that nobody has seen before (PRD 33, 0409): a directory
	// import, an MDM or cloud read, an agent's view of its network.
	DeviceUnmanagedFound Kind = "device.unmanaged_found"
	// AgentTamper tells administrators a device reported tampering: its
	// config edited, its service hardening removed, or an uninstall tried
	// without the code (0097 widens the preference check).
	AgentTamper Kind = "agent.tamper"
	// AdaptiveStrictRepeat is stricter-on-repeat engaging: one user's
	// justified overrides of one rule reached the threshold, and the rule now
	// blocks for them for a day (0100). Sent to admins only.
	AdaptiveStrictRepeat Kind = "adaptive.strict_repeat"
	// DeviceIsolated is a device cut off the network, or let back on, or an
	// isolation the device could not apply (0113).
	DeviceIsolated Kind = "device.isolated"
	// FIMChanges is changes to watched files on one device on one day: one
	// feed row per device-day, never one per change (0113).
	FIMChanges Kind = "fim.changes"
	// RemoteUnattended is an unattended remote session starting on a server
	// or kiosk: nobody at the device was asked, so the owners are told
	// (0115).
	RemoteUnattended Kind = "remote.unattended"
	// PatchKEV is a patch that fixes a CISA known-exploited vulnerability and
	// is still missing on at least one device: one notice per patch (0161).
	PatchKEV Kind = "patch.kev"
	// RolloutWaiting is a bundle that passed every gate at a ring of a
	// rollout promoted by hand, and waits for a person (0161).
	RolloutWaiting Kind = "rollout.waiting"
	// SIEMDelivery is a SIEM destination that stopped delivering, or that
	// resumed after a gap (0161).
	SIEMDelivery Kind = "siem.delivery"
	// MemberJoined is someone accepting an invitation (0161).
	MemberJoined Kind = "member.joined"
	// ChangeApprovalRequested is a change waiting for a second person's
	// approval, sent to the workspace's approvers (gaps-p8, GC6).
	ChangeApprovalRequested Kind = "change_approval.requested"
	// The approval workflow engine's notices (PRD 17, approvalflow):
	// a stage is waiting for you, a reminder while it waits, an SLA that
	// lapsed and was escalated to you, and an emergency override.
	ApprovalWaiting   Kind = "approval.waiting"
	ApprovalReminder  Kind = "approval.reminder"
	ApprovalEscalated Kind = "approval.escalated"
	ApprovalEmergency Kind = "approval.emergency"
	// CleanupOverdue: a data owner did not answer a clean-up task by its
	// deadline (PRD 39, 0550/0552).
	CleanupOverdue Kind = "cleanup.overdue"
	// InsiderIndicator: an insider-risk indicator is waiting for a person to
	// review it (PRD 4/5). An indicator, never a verdict (Rule 23).
	InsiderIndicator Kind = "insider.indicator"
	// ServiceRequestFiled / ServiceRequestDecided: the self-service portal
	// (PRD 40). Decided goes to the person who asked.
	ServiceRequestFiled   Kind = "service_request.filed"
	ServiceRequestDecided Kind = "service_request.decided"
	// --- Patch alert kinds (N1, G-70) ------------------------------------------
	// PatchLostAfterInstall is a device that went silent after an install.
	PatchLostAfterInstall Kind = "patch.lost_after_install"
	// PatchPackageBlocked is the kill switch: a package will not be installed.
	PatchPackageBlocked Kind = "patch.package_blocked"
	// PatchDrifted is a verified install that inventory no longer shows.
	PatchDrifted Kind = "patch.drifted"
	// PatchDriftRepairSuppressed is the drift loop refusing to open another
	// auto-repair deployment because a persistent removal cause has hit the
	// churn cap; a human should look at why the package keeps leaving.
	PatchDriftRepairSuppressed Kind = "patch.drift_repair_suppressed"
	// PatchCompromisedKey tells administrators a signing key was compromised
	// or revoked.
	PatchCompromisedKey Kind = "patch.compromised_key"
	// PatchSignatureFailure means a bundle's signature check failed.
	PatchSignatureFailure Kind = "patch.signature_failure"
	// PatchInstallFailure is a device whose install failed.
	PatchInstallFailure Kind = "patch.install_failure"
	// PatchHealthCheckFailure is a post-install health check failure.
	PatchHealthCheckFailure Kind = "patch.health_check_failure"
	// PatchRejectedBundle is a bundle that was rejected at intake.
	PatchRejectedBundle Kind = "patch.rejected_bundle"
	// PatchOutOfSupportBuild is a device running an out-of-support OS build.
	PatchOutOfSupportBuild Kind = "patch.out_of_support_build"
	// PatchStaleAcquisition is a stale acquisition report (> 8 days).
	PatchStaleAcquisition Kind = "patch.stale_acquisition"
	// PatchStaleIntel is stale intelligence data.
	PatchStaleIntel Kind = "patch.stale_intel"
	// PatchExpiringCert is a signing cert that is expiring soon.
	PatchExpiringCert Kind = "patch.expiring_cert"
	// PatchExpiringException is an exception expiring within 7 days.
	PatchExpiringException Kind = "patch.expiring_exception"
	// PatchWaitingApproval is a package or deployment waiting for approval.
	PatchWaitingApproval Kind = "patch.waiting_approval"
	// PatchSignInFlood is repeated failed sign-in attempts.
	PatchSignInFlood Kind = "patch.sign_in_flood"
	// PatchRecentResetApproved is a recently-reset account that was approved.
	PatchRecentResetApproved Kind = "patch.recent_reset_approved"
	// DatasetDropped is a publish whose policies name a dataset the catalog
	// no longer has. Those conditions cannot match.
	DatasetDropped Kind = "dataset.dropped"
	// AuditChainBroken is a daily chain check that did not verify.
	AuditChainBroken Kind = "audit.chain_broken"
	// IngestSaturated is a tenant over its hard ingest cap. Batches are
	// refused and stay on the agent; nothing is dropped on purpose.
	IngestSaturated Kind = "ingest.saturated"
	// EnforcementFailOpen is a device whose shim allowed an operation
	// because the decision did not answer in time.
	EnforcementFailOpen Kind = "enforcement.fail_open"
	// EnforcementOverloaded is the same failure by the other route: the
	// device's decision engine was saturated (its queue full) and let the
	// operation through without a decision at all.
	EnforcementOverloaded Kind = "enforcement.overloaded"
	// PlatformAnomaly is the platform watching itself (PRD Part H): a site's
	// check-ins dropped, refused events spiked, or one package's installs
	// started failing far above their usual rate (internal/server/insights).
	PlatformAnomaly Kind = "platform.anomaly"
)

// Timing is how often a person wants email for a kind.
const (
	TimingInstant = "instant"
	TimingHourly  = "hourly"
	TimingDaily   = "daily"
)

// Definition is one row of the catalogue: the label and note the console
// shows, and the defaults a person starts with.
type Definition struct {
	Kind  Kind
	Label string
	Note  string
	// DefaultEmail and DefaultTiming are what a person who never saved a
	// preference gets.
	DefaultEmail  bool
	DefaultTiming string
	// Locked means the kind cannot be turned off, only routed: an incident
	// assigned to you always reaches you somewhere.
	Locked bool
	// Critical kinds wake a person through quiet hours when they asked for
	// that ("still wake me for critical incidents and enforcement changes").
	Critical bool
	// KindClass is whether the alert is a condition (auto-closes) or an event
	// (needs acknowledgement).
	KindClass string
	// Roles is who hears a workspace-wide notice of this kind (one with no
	// named Recipient): built-in console roles. Nil is ConsoleRoles. An
	// employee-role account is never in it -- the self-service role reaches
	// only its own pages, and a notice about someone else's incident or a
	// fleet-wide event is not its business. A notice addressed to a person
	// by name ("your request was decided") reaches them whatever their role.
	Roles []string
}

// ConsoleRoles are the roles that work in the console: every workspace-wide
// notice goes to these unless its kind narrows it further.
var ConsoleRoles = []string{"owner", "admin", "analyst", "auditor"}

// approverRoles narrows a notice to the people who can act on it: an
// approval only an owner or admin may give.
var approverRoles = []string{"owner", "admin"}

// hears reports whether a person with role is in the kind's audience for a
// workspace-wide notice.
func (d Definition) hears(role string) bool {
	roles := d.Roles
	if roles == nil {
		roles = ConsoleRoles
	}
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// Catalog is every kind in the order the console lists them.
var Catalog = []Definition{
	{Kind: IncidentAssigned, Label: "Incident assigned to me", Note: "Always on. You can only change where.",
		DefaultEmail: true, DefaultTiming: TimingInstant, Locked: true},
	{Kind: IncidentCritical, Label: "Critical incident opened", Note: "Risk 80 or above, any owner",
		DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: IncidentHigh, Label: "High incident opened", Note: "Risk 60 to 79",
		DefaultEmail: false, DefaultTiming: TimingHourly},
	{Kind: ApprovalRequested, Label: "Approval requested", Note: "An employee asked to proceed",
		DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: IncidentOverdue, Label: "Incident past SLA", Note: "Open longer than the policy allows",
		DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: IncidentSecretMatch, Label: "Secret-shaped match",
		Note:         "An open incident named a secret-shaped detector. The matched text is not included. Whether the key is still live is unknown.",
		DefaultEmail: false, DefaultTiming: TimingInstant},
	{Kind: RolloutHalted, Label: "Rollout held or halted", Note: "A ring failed its gate",
		DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: EnforcementDisabled, Label: "Emergency stop engaged", Note: "Blocking switched off for the whole fleet",
		DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: WeeklySummary, Label: "Weekly summary", Note: "Monday 08:00, counts and trends",
		DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: BreakglassActivated, Label: "Break-glass access started", Note: "Someone took time-boxed elevated access. Always on.",
		DefaultEmail: true, DefaultTiming: TimingInstant, Locked: true, Critical: true},
	// Always on, like the activation itself: a pending request no one sees is
	// a second person who never arrives.
	{Kind: BreakglassRequested, Label: "Break-glass access requested",
		Note:         "A second person's approval is waiting for a break-glass activation. Always on.",
		DefaultEmail: true, DefaultTiming: TimingInstant, Locked: true, Critical: true, Roles: approverRoles},
	{Kind: BreakglassEnded, Label: "Break-glass access ended", Note: "An elevation was revoked or expired",
		DefaultEmail: true, DefaultTiming: TimingInstant},
	// Daily by default: a gap is worth knowing about the same day, and a
	// fleet-wide one (an extension update that broke) is one email, not one
	// per device. The console feed still gets it as it happens.
	{Kind: DeviceCoverageGap, Label: "Device coverage gap", Note: "A device stopped being fully protected",
		DefaultEmail: true, DefaultTiming: TimingDaily},
	// Daily: a directory import can name hundreds at once, and the work it
	// starts (putting the agent on them) is planned, not paged.
	{Kind: DeviceUnmanagedFound, Label: "Machines without the agent found", Note: "A discovery source named machines that have no agent",
		DefaultEmail: true, DefaultTiming: TimingDaily},
	// Critical: someone interfering with the agent is a security event.
	{Kind: AgentTamper, Label: "Agent tampering", Note: "A device's agent was altered, or someone tried to remove it without the code",
		DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	// Hourly: an admin wants to know the same morning that a rule now blocks
	// someone, and may lift it; one email an hour rolls up a busy day.
	{Kind: AdaptiveStrictRepeat, Label: "Stricter-on-repeat engaged",
		Note:         "A rule now blocks one user for a day after repeated justified overrides",
		DefaultEmail: true, DefaultTiming: TimingHourly},
	// Instant: someone at that device has just lost the network, or got it
	// back, and the people who answer the helpdesk phone should know.
	{Kind: DeviceIsolated, Label: "Device isolated or released", Note: "A device was cut off the network, let back on, or could not be isolated",
		DefaultEmail: true, DefaultTiming: TimingInstant},
	// Daily: file integrity is a summary, not an alarm per change.
	{Kind: FIMChanges, Label: "Watched files changed", Note: "Daily summary of changes to hosts, sudoers, cron, services and startup files",
		DefaultEmail: true, DefaultTiming: TimingDaily},
	// Always on: nobody at the device was asked, so somebody must hear.
	{Kind: RemoteUnattended, Label: "Unattended remote session started",
		Note:         "A technician connected to a server or kiosk without anyone there to ask. Always on.",
		DefaultEmail: true, DefaultTiming: TimingInstant, Locked: true},
	// Daily: a known-exploited patch matters the same day, not the same
	// minute, and the feed has it at once.
	{Kind: PatchKEV, Label: "Known-exploited patch missing",
		Note:         "A patch for a CISA known-exploited vulnerability is still missing on a device",
		DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: RolloutWaiting, Label: "Rollout waiting to be promoted",
		Note:         "A bundle passed every gate at a ring and waits for someone to promote it",
		DefaultEmail: false, DefaultTiming: TimingHourly},
	{Kind: SIEMDelivery, Label: "SIEM delivery stopped or resumed",
		Note:         "Events stopped reaching a SIEM destination, or started again",
		DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: MemberJoined, Label: "Member joined", Note: "Someone accepted an invitation to the workspace",
		DefaultEmail: false, DefaultTiming: TimingDaily},
	// Instant: a request expires on its own clock, and a second person who
	// hears about it tomorrow may hear about it too late.
	{Kind: ChangeApprovalRequested, Label: "Change waiting for approval",
		Note:         "Someone proposed a change that needs a second person to approve it",
		DefaultEmail: true, DefaultTiming: TimingInstant, Roles: approverRoles},
	// Instant: a stage has an SLA, and a reminder an hour late defeats it.
	{Kind: ApprovalWaiting, Label: "Approval stage waiting for you",
		Note:         "A request reached a stage of its approval policy that you can approve",
		DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: ApprovalReminder, Label: "Approval reminder",
		Note:         "A request is still waiting at a stage you can approve",
		DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: ApprovalEscalated, Label: "Approval escalated to you",
		Note:         "A stage passed its SLA and you are the fallback approver",
		DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	// Always on: an override of the approval chain is the thing every owner
	// and admin must hear about, like break-glass.
	{Kind: ApprovalEmergency, Label: "Emergency approval used",
		Note:         "Someone overrode the remaining stages of an approval. Always on.",
		DefaultEmail: true, DefaultTiming: TimingInstant, Locked: true, Critical: true, Roles: approverRoles},
	{Kind: CleanupOverdue, Label: "Data owner did not answer",
		Note: "A clean-up task for a sensitive file passed its deadline without the owner's answer", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: InsiderIndicator, Label: "Insider-risk indicator to review",
		Note: "An unusual-activity indicator needs a person to look at it. It is not a finding of wrongdoing.", DefaultEmail: false, DefaultTiming: TimingDaily},
	{Kind: ServiceRequestFiled, Label: "Self-service request filed",
		Note: "Someone asked for USB access, a DLP exception or software in the self-service portal", DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: ServiceRequestDecided, Label: "My request was decided",
		Note: "A request you filed in the self-service portal was approved or denied", DefaultEmail: true, DefaultTiming: TimingInstant},
	// --- Patch alert kinds (N1, G-70) ------------------------------------------
	{Kind: PatchLostAfterInstall, Label: "Patch: device lost after install",
		Note: "A device went silent after a patch was installed", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchPackageBlocked, Label: "Patch: package blocked",
		Note: "A package was blocked and will not be installed", DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: PatchDrifted, Label: "Patch: install drifted",
		Note: "A verified install is no longer on a device", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchDriftRepairSuppressed, Label: "Patch: auto-repair paused",
		Note: "Inventory kept dropping a package, so no new repair deployment is opened while the cap holds", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: DatasetDropped, Label: "Dataset missing from a publish",
		Note: "A policy names a dataset that is not in the catalog, so that condition cannot match", DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: AuditChainBroken, Label: "Audit chain does not verify",
		Note: "The daily check of the audit hash chain failed", DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: IngestSaturated, Label: "Event ingest is over its cap",
		Note: "Events were refused and kept on the device until the tenant is under its cap", DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: EnforcementFailOpen, Label: "Enforcement allowed an operation it did not decide",
		Note: "A device's shim timed out and allowed the operation", DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: EnforcementOverloaded, Label: "Enforcement engine saturated; operations let through",
		Note: "A device's decision queue was full, so it allowed operations it did not decide at all", DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: PlatformAnomaly, Label: "Platform anomaly",
		Note: "A site's check-ins dropped, refused events spiked, or a package's installs started failing", DefaultEmail: true, DefaultTiming: TimingHourly},
	{Kind: PatchCompromisedKey, Label: "Patch: signing key compromised",
		Note: "A patch signing key was compromised or revoked", DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: PatchSignatureFailure, Label: "Patch: signature verification failed",
		Note: "A patch bundle's signature check failed", DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: PatchInstallFailure, Label: "Patch: install failed",
		Note: "A device failed to install a patch", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchHealthCheckFailure, Label: "Patch: health check failed",
		Note: "A post-install health check failed on a device", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchRejectedBundle, Label: "Patch: bundle rejected",
		Note: "A patch bundle was rejected at intake", DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: PatchOutOfSupportBuild, Label: "Patch: out-of-support OS build",
		Note: "A device is on an OS build no longer supported by patch policy", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchStaleAcquisition, Label: "Patch: stale acquisition report",
		Note: "An acquisition report has not been received in over 8 days", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchStaleIntel, Label: "Patch: stale intelligence data",
		Note: "Patch intelligence data has not been updated", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchExpiringCert, Label: "Patch: signing cert expiring",
		Note: "A patch signing certificate is expiring soon", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchExpiringException, Label: "Patch: exception expiring",
		Note: "A patch exception is expiring within 7 days", DefaultEmail: true, DefaultTiming: TimingDaily},
	{Kind: PatchWaitingApproval, Label: "Patch: waiting for approval",
		Note: "A patch package or deployment is waiting for approval", DefaultEmail: true, DefaultTiming: TimingInstant},
	{Kind: PatchSignInFlood, Label: "Patch: sign-in flood detected",
		Note: "Repeated failed sign-in attempts detected", DefaultEmail: true, DefaultTiming: TimingInstant, Critical: true},
	{Kind: PatchRecentResetApproved, Label: "Patch: recently-reset account approved",
		Note: "A recently-reset account was approved for access", DefaultEmail: false, DefaultTiming: TimingHourly},
}

// Lookup finds a kind's definition.
func Lookup(kind string) (Definition, bool) {
	for _, d := range Catalog {
		if string(d.Kind) == kind {
			return d, true
		}
	}
	return Definition{}, false
}

// EffectiveKindClass returns the kind class for a Definition, defaulting to
// "event" when the catalog entry does not specify one.
func EffectiveKindClass(d Definition) string {
	if d.KindClass == "" {
		return "event"
	}
	return d.KindClass
}

// ValidTiming reports whether a timing value is one the schema accepts.
func ValidTiming(t string) bool {
	return t == TimingInstant || t == TimingHourly || t == TimingDaily
}

// Payload is what a caller knows about the event. Title and Body are
// already written for a reader; Link is a console path ("/incidents").
type Payload struct {
	Title string
	Body  string
	Link  string
	// Recipient narrows the event to one person -- an incident assigned to
	// them. Nil means everyone in the kind's audience (Definition.Roles,
	// console roles by default) whose preference is on.
	Recipient *uuid.UUID
	// SkipRoutes leaves the workspace's routes (Slack, Teams, webhooks)
	// out: for the second and later of several per-person emits of one
	// event, so a channel hears about it once.
	SkipRoutes bool
}

// Options configure a Service. Every field is optional; a nil Mailer means
// feed rows are written and email is skipped, the same "not configured"
// state api.Options.Mailer already has.
type Options struct {
	Mailer mailer.Sender
	// Sealer opens a route's sealed secret or routing key. Nil fails those
	// routes closed, the same as auto-filed tickets.
	Sealer pki.Sealer
	// Reach is the SSRF policy a route URL is dialled under.
	Reach siem.Reach
	// BaseURL makes links absolute in email and route deliveries. Empty
	// leaves them as console paths.
	BaseURL string
	Log     *slog.Logger
	Now     func() time.Time
	// SyncDelivery makes Emit send email and deliver to routes before it
	// returns, rather than on a goroutine of its own. For tests, which
	// want to assert on a mailbox the moment Emit comes back; a server
	// leaves it false so an ingest batch is never held behind a relay or
	// a Slack endpoint.
	SyncDelivery bool
	// SMS is the configuration for the SMS gateway. Nil disables SMS
	// delivery entirely.
	SMS *SMSConfig
	// InternalDestinationsOnly refuses to send to external addresses.
	// Used for air-gapped deployments.
	InternalDestinationsOnly bool
}

// SMSConfig holds the configuration for the SMS gateway.
type SMSConfig struct {
	// GatewayURL is the HTTP endpoint for sending SMS messages.
	GatewayURL string
	// APIKey authenticates to the gateway.
	APIKey string
	// From is the sender ID displayed on the recipient's device.
	From string
}

// Service fans events out. A nil *Service is safe to call: every method
// returns immediately, so a caller built without notifications wired up
// needs no guard of its own.
type Service struct {
	db      *store.DB
	mail    mailer.Sender
	sealer  pki.Sealer
	reach   siem.Reach
	baseURL string
	log     *slog.Logger
	now     func() time.Time
	sync    bool
	// people names users under the tenant's pseudonym setting; see Who.
	people *people.Resolver
	// SMS gateway configuration.
	sms         *SMSConfig
	smsInternal bool
	// events is where structured events go besides the feed: the workflow
	// engine (automation.Workflows.Fire), wired by main. Nil drops them.
	events func(ctx context.Context, tenantID uuid.UUID, trigger string, fields map[string]any)
}

// SetEventSink registers what receives structured events (Event): the
// automation workflow engine's Fire. Set once at startup, before serving.
func (s *Service) SetEventSink(f func(ctx context.Context, tenantID uuid.UUID, trigger string, fields map[string]any)) {
	if s != nil {
		s.events = f
	}
}

// Event hands a structured event to the sink, for the sweeps that already
// hold this service (coverage gaps, known-exploited patches) and so need no
// new dependency to start a workflow. Nil-safe, never fails its caller, and
// says nothing to anyone by itself: telling people is Emit's job.
func (s *Service) Event(ctx context.Context, tenantID uuid.UUID, trigger string, fields map[string]any) {
	if s == nil || s.events == nil {
		return
	}
	s.events(ctx, tenantID, trigger, fields)
}

// New builds a Service.
func New(db *store.DB, opt Options) *Service {
	s := &Service{
		db: db, mail: opt.Mailer, sealer: opt.Sealer, reach: opt.Reach,
		baseURL: strings.TrimRight(opt.BaseURL, "/"), log: opt.Log, now: opt.Now,
		sync:        opt.SyncDelivery,
		people:      people.NewResolver(db, opt.Sealer),
		sms:         opt.SMS,
		smsInternal: opt.InternalDestinationsOnly,
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// Mailer reports whether email is configured at all, for a handler that
// wants to say so before trying.
func (s *Service) Mailer() mailer.Sender {
	if s == nil {
		return nil
	}
	return s.mail
}

// Emit records an event for everyone it concerns and delivers it.
//
// Best-effort in two parts. The feed rows are written before Emit returns:
// they are the one part that must land, and they are a single insert.
// Email and route deliveries then go on a goroutine of their own, detached
// from the caller's context and bounded by emitTimeout, so a handler
// returning (and cancelling its context) does not lose them and an ingest
// batch is never held open behind a slow relay or a dead Slack endpoint --
// the agent listener gives a batch sixty seconds in all. Each delivery is
// logged on failure and never stops the next; an instant email that fails
// is picked up by the digest tick as a pending row. Options.SyncDelivery
// keeps the second part on the caller's path, for tests.
func (s *Service) Emit(ctx context.Context, tenantID uuid.UUID, kind Kind, p Payload) {
	if s == nil || s.db == nil {
		return
	}
	def, ok := Lookup(string(kind))
	if !ok {
		s.log.Warn("notify: unknown kind", "kind", kind)
		return
	}
	// Detached from the request: a handler returning must not lose the
	// rows, and the delivery goroutine below outlives it by design.
	base := context.WithoutCancel(ctx)
	ctx, cancel := context.WithTimeout(base, feedWriteTimeout)
	defer cancel()
	now := s.now().UTC()

	recipients, err := s.recipients(ctx, tenantID, def, p)
	if err != nil {
		s.log.Warn("notify: resolve recipients failed", "kind", kind, "err", err)
		return
	}

	rows := make([]store.Notification, 0, len(recipients))
	var instant []int // indexes into rows whose email goes right now
	for _, r := range recipients {
		n := store.Notification{
			UserID: r.UserID, Kind: string(kind), Title: p.Title, Body: p.Body, Link: p.Link,
			CreatedAt: now, EmailTiming: "none", EmailAfter: now, KindClass: EffectiveKindClass(def),
		}
		pref := effectivePreference(def, r)
		if pref.Email && s.mail != nil {
			n.EmailTiming = pref.Timing
			if r.HasQuietHours {
				if inside, until := QuietWindow(r.QuietHours, now); inside && !(def.Critical && r.QuietHours.CriticalOverride) {
					n.EmailAfter = until
				}
			}
			if n.EmailTiming == TimingInstant && !n.EmailAfter.After(now) {
				instant = append(instant, len(rows))
			}
		}
		rows = append(rows, n)
	}
	if err := s.db.InsertNotifications(ctx, tenantID, rows); err != nil {
		s.log.Warn("notify: write feed failed", "kind", kind, "err", err)
		return
	}

	deliver := func() {
		ctx, cancel := context.WithTimeout(base, emitTimeout)
		defer cancel()
		s.deliverInstant(ctx, tenantID, kind, rows, instant, recipients)
		if !p.SkipRoutes {
			s.deliverToRoutes(ctx, tenantID, kind, p)
		}
	}
	if s.sync {
		deliver()
		return
	}
	go deliver()
}

// deliverInstant sends the emails Emit decided go right now and marks each
// row emailed as it lands.
func (s *Service) deliverInstant(ctx context.Context, tenantID uuid.UUID, kind Kind,
	rows []store.Notification, instant []int, recipients []store.NotificationRecipient) {
	for _, i := range instant {
		n := rows[i]
		to := recipientEmail(recipients, n.UserID)
		subject, body := s.singleEmail(n)
		var err error
		attempts := 0
		for attempts = 1; attempts <= 3; attempts++ {
			err = s.mail.Send(ctx, to, subject, body)
			if err == nil {
				break
			}
			if attempts == 3 {
				break
			}
			select {
			case <-ctx.Done():
				err = ctx.Err()
				attempts = 3
			case <-time.After(time.Duration(attempts) * 200 * time.Millisecond):
			}
		}
		now := s.now().UTC()
		nid := n.ID
		if err != nil {
			// Left unmarked: the digest tick retries it as a pending instant
			// row, so a relay blip delays the notice rather than losing it.
			s.log.Warn("notify: email failed", "kind", kind, "to", to, "err", err)
			_, _ = s.db.RecordNotificationDelivery(ctx, tenantID, store.NotificationDelivery{
				NotificationID: &nid,
				Channel:        "email",
				Status:         "failed",
				Attempts:       attempts,
				Error:          err.Error(),
				SentAt:         now,
			})
			continue
		}
		_, _ = s.db.RecordNotificationDelivery(ctx, tenantID, store.NotificationDelivery{
			NotificationID: &nid,
			Channel:        "email",
			Status:         "sent",
			Attempts:       attempts,
			SentAt:         now,
			DeliveredAt:    &now,
		})
		if err := s.db.MarkNotificationsEmailed(ctx, tenantID, []uuid.UUID{n.ID}, now); err != nil {
			s.log.Warn("notify: mark emailed failed", "err", err)
		}
	}
}

// feedWriteTimeout bounds the part of Emit the caller waits for: resolving
// recipients and one insert.
const feedWriteTimeout = 5 * time.Second

// emitTimeout bounds the delivery of one event end to end. Generous enough
// for a relay and a couple of webhooks, short enough that a dead Slack
// endpoint does not pile up goroutines for minutes behind it.
const emitTimeout = 20 * time.Second

func recipientEmail(rs []store.NotificationRecipient, id uuid.UUID) string {
	for _, r := range rs {
		if r.UserID == id {
			return r.Email
		}
	}
	return ""
}

// recipients resolves who hears about an event: the named person for an
// assignment, otherwise everyone in the kind's audience -- the console roles
// it names, never an employee-role account. Preference filtering is
// applied by the caller per row, since a person with email off still gets
// the feed row -- "off" means "do not email me", not "hide it".
//
// That is also why a locked kind ignores the saved preference: the row
// cannot be turned off, so it is not consulted.
func (s *Service) recipients(ctx context.Context, tenantID uuid.UUID, def Definition, p Payload) ([]store.NotificationRecipient, error) {
	all, err := s.db.NotificationRecipients(ctx, tenantID, string(def.Kind))
	if err != nil {
		return nil, err
	}
	if p.Recipient == nil {
		var out []store.NotificationRecipient
		for _, r := range all {
			if !def.hears(r.Role) {
				continue
			}
			if effectivePreference(def, r).Email || !r.HasPreference {
				out = append(out, r)
				continue
			}
			// Saved and switched off: no feed row either. A person who said
			// "not high incidents" should not find eighty of them in the
			// bell on Monday.
		}
		return out, nil
	}
	for _, r := range all {
		if r.UserID == *p.Recipient {
			return []store.NotificationRecipient{r}, nil
		}
	}
	return nil, nil
}

// effectivePreference is the saved preference or the catalogue default,
// with the locked rule applied: a locked kind is always on.
func effectivePreference(def Definition, r store.NotificationRecipient) store.NotificationPreference {
	pref := store.NotificationPreference{
		UserID: r.UserID, Kind: string(def.Kind), Email: def.DefaultEmail, Timing: def.DefaultTiming,
	}
	if r.HasPreference {
		pref = r.Preference
	}
	if def.Locked {
		pref.Email = true
		pref.Timing = TimingInstant
	}
	if !ValidTiming(pref.Timing) {
		pref.Timing = TimingInstant
	}
	return pref
}

// QuietWindow reports whether now falls inside a person's quiet hours and,
// if so, when the window ends -- the earliest a delayed email may go.
//
// Overnight windows (from 22:00 until 07:30) are the common case and the
// one worth getting right: inside means "after from today" or "before to
// today", and the end is tomorrow's to when we are past from, today's
// when we are before to. A window with from == to is empty, never inside.
// An unknown timezone is read as UTC rather than failing: a bad timezone
// should delay nothing, not everything.
func QuietWindow(q store.QuietHours, now time.Time) (inside bool, until time.Time) {
	if !q.Enabled || q.FromMinute == q.ToMinute {
		return false, time.Time{}
	}
	loc, err := time.LoadLocation(q.Timezone)
	if err != nil || loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	minute := local.Hour()*60 + local.Minute()
	midnight := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	endToday := midnight.Add(time.Duration(q.ToMinute) * time.Minute)

	if q.FromMinute < q.ToMinute {
		if minute >= q.FromMinute && minute < q.ToMinute {
			return true, endToday.UTC()
		}
		return false, time.Time{}
	}
	// Overnight.
	switch {
	case minute >= q.FromMinute:
		return true, endToday.AddDate(0, 0, 1).UTC()
	case minute < q.ToMinute:
		return true, endToday.UTC()
	}
	return false, time.Time{}
}

// --- Email ------------------------------------------------------------------

func (s *Service) absolute(link string) string {
	if link == "" {
		return ""
	}
	if s.baseURL == "" || strings.HasPrefix(link, "http") {
		return link
	}
	return s.baseURL + link
}

// singleEmail is one notification as an email: the title is the subject,
// the body is the body, and the link comes last.
func (s *Service) singleEmail(n store.Notification) (subject, body string) {
	subject = "[DSS ONE] " + n.Title
	body = n.Body
	if link := s.absolute(n.Link); link != "" {
		body += "\n\nOpen it: " + link
	}
	body += "\n\n" + emailFooter
	return subject, body
}

// digestEmail is several notifications as one email: a line each, counts
// and titles only, which is all a feed row holds anyway.
func (s *Service) digestEmail(rows []store.PendingNotificationEmail, timing string) (subject, body string) {
	what := "Hourly digest"
	switch timing {
	case TimingDaily:
		what = "Daily digest"
	case TimingInstant:
		what = "While you were away"
	}
	subject = fmt.Sprintf("[DSS ONE] %s: %d notifications", what, len(rows))
	var b strings.Builder
	fmt.Fprintf(&b, "%d notifications since your last digest.\n\n", len(rows))
	for _, r := range rows {
		fmt.Fprintf(&b, "- %s  (%s)\n", r.Title, r.CreatedAt.UTC().Format("Mon 02 Jan 15:04 UTC"))
		if r.Body != "" {
			fmt.Fprintf(&b, "  %s\n", r.Body)
		}
	}
	if s.baseURL != "" {
		fmt.Fprintf(&b, "\nOpen the console: %s/notifications\n", s.baseURL)
	}
	b.WriteString("\n" + emailFooter)
	return subject, b.String()
}

const emailFooter = "This is an automated notice from DSS ONE. " +
	"It names who, which device and which channel, and never a file name, " +
	"a matched value or evidence -- those stay behind sign-in. " +
	"Change what reaches you under Notifications in the console."

// DeliverPending sends every email that is now due: instant rows a quiet
// window or a relay failure held back, and hourly or daily digests whose
// oldest row has waited its interval. Called by the maintenance tick.
//
// A digest goes when its oldest row is old enough, not on the hour: a
// person gets at most one hourly email per hour and never waits more than
// an hour for the first notice in it, without this tick needing a schedule
// of its own that two replicas would have to agree on.
func (s *Service) DeliverPending(ctx context.Context) error {
	if s == nil || s.db == nil || s.mail == nil {
		return nil
	}
	now := s.now().UTC()
	pending, err := s.db.PendingNotificationEmails(ctx, now)
	if err != nil {
		return err
	}

	type key struct {
		tenant, user uuid.UUID
		timing       string
	}
	groups := map[key][]store.PendingNotificationEmail{}
	var order []key
	for _, p := range pending {
		k := key{p.TenantID, p.UserID, p.EmailTiming}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], p)
	}

	var firstErr error
	for _, k := range order {
		rows := groups[k]
		oldest := rows[0].CreatedAt
		switch k.timing {
		case TimingHourly:
			if now.Sub(oldest) < time.Hour {
				continue
			}
		case TimingDaily:
			if now.Sub(oldest) < 24*time.Hour {
				continue
			}
		}

		var subject, body string
		if len(rows) == 1 {
			subject, body = s.singleEmail(rows[0].Notification)
		} else {
			subject, body = s.digestEmail(rows, k.timing)
		}
		if err := s.mail.Send(ctx, rows[0].UserEmail, subject, body); err != nil {
			s.log.Warn("notify: digest email failed", "to", rows[0].UserEmail, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		ids := make([]uuid.UUID, 0, len(rows))
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
		if err := s.db.MarkNotificationsEmailed(ctx, k.tenant, ids, s.now().UTC()); err != nil {
			s.log.Warn("notify: mark emailed failed", "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// WeeklySummaries emits weekly.summary for every tenant whose local time
// has passed Monday 08:00 this week and which has not had one since. The
// tick that calls this runs every few minutes, so "08:00" lands within one
// interval.
//
// "Had one since" is tenants.weekly_summary_sent_at, claimed before the
// summary is emitted and regardless of who receives it. It is not the
// feed: a workspace whose people have all switched the kind off, or which
// has a Slack route and no members, writes no feed row, and keying off
// the feed re-sent its summary to the route on every tick all week.
func (s *Service) WeeklySummaries(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	tenants, err := s.db.TenantsForWeeklySummary(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	var firstErr error
	for _, t := range tenants {
		due, ok := WeeklyDue(t.Timezone, now)
		if !ok {
			continue
		}
		if t.SummarySentAt != nil && !t.SummarySentAt.Before(due) {
			continue
		}
		claimed, err := s.db.ClaimWeeklySummary(ctx, t.ID, due, now.UTC())
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !claimed {
			continue // another replica got there between the list and the claim
		}
		counts, err := s.db.IncidentWeekCountsSince(ctx, t.ID, due.AddDate(0, 0, -7))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		s.Emit(ctx, t.ID, WeeklySummary, Payload{
			Title: "Weekly summary",
			Body: fmt.Sprintf("Last week: %d incidents opened, %d of them critical, %d resolved. %d still open.",
				counts.Opened, counts.Critical, counts.Resolved, counts.OpenNow),
			Link: "/incidents",
		})
	}
	return firstErr
}

// WeeklyDue is the most recent Monday 08:00 in tz at or before now, and
// whether now has reached it this week -- true from Monday 08:00 local
// through to the following Monday 07:59. Pure, so the schedule is testable
// without a clock.
func WeeklyDue(tz string, now time.Time) (time.Time, bool) {
	loc, err := time.LoadLocation(tz)
	if err != nil || loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	// Days back to this week's Monday.
	back := (int(local.Weekday()) + 6) % 7
	monday := time.Date(local.Year(), local.Month(), local.Day()-back, 8, 0, 0, 0, loc)
	if local.Before(monday) {
		// Monday before 08:00: the due moment is last week's, already
		// handled; nothing is due until later today.
		return monday.AddDate(0, 0, -7).UTC(), false
	}
	return monday.UTC(), true
}

// IncidentLink is the console path that opens one incident (the Incidents
// page selects ?id= on arrival), or the list when there is no incident.
func IncidentLink(id uuid.UUID) string {
	if id == uuid.Nil {
		return "/incidents"
	}
	return "/incidents?id=" + id.String()
}
