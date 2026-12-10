// Package ingest accepts event batches from agents.
//
// Everything here runs on data an endpoint chose to send, so the validation is
// the interesting part: an agent is a trusted-but-compromisable component, and
// a control plane that believes whatever a laptop tells it about which device
// it is has no tenant boundary at all.
package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/secretdet"
	"github.com/dataspace-security/dssone/internal/server/integrations"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/mcpname"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// Limits. Agents batch at 100 events or 1 MB per docs/AGENT_PROTOCOL.md §2, so
// these are the protocol's own numbers with a little headroom.
const (
	MaxBatchSize   = 200
	MaxEventIDLen  = 64
	MaxPathLen     = 4096
	MaxEvidenceLen = 16 << 10
	MaxDetectors   = 64
	MaxStringLen   = 512
	// MaxJustificationLen matches the column constraint. A user typing a reason
	// needs a sentence and a ticket number, not a payload.
	MaxJustificationLen = 2000
	// MaxClockSkew is how far ahead of the server an event may claim to be.
	// Endpoint clocks drift; they do not drift by an hour.
	MaxClockSkew = time.Hour
	// MaxEventAge bounds how far back an event may be dated: the default event
	// retention, 400 days. A laptop that was off the network queues what it sees
	// on disk and sends it on reconnecting, and a device is never retired by being
	// switched off, so the oldest event in a late delivery can be a long way back.
	// Anything older than the longest default retention would be swept straight
	// away, so it is refused as a broken clock rather than stored to be deleted.
	//
	// Storing a late event needs a partition for its month (there is no default
	// partition), which maintenance.EventPartitionMonthsBehind keeps in place, and
	// retention must not drop partitions inside the window
	// (retention.ingestAcceptWindow). A test holds the three in step.
	MaxEventAge = 400 * 24 * time.Hour
	// AnnounceMaxAge is how old an event may be and still page anyone, by
	// notification or webhook, for the incident it opens. Older than this, the
	// incident is recorded and listed like any other and nobody is told: it is
	// history delivered late, not something happening.
	AnnounceMaxAge = 72 * time.Hour

	// IngestRateLimitWindow and IngestRateLimitMaxEvents bound how many
	// events one tenant may push through this replica before a batch is
	// refused and asked to come back later -- the per-tenant ingest rate
	// limit ADR-0003 named as the mitigation for a noisy tenant sharing a
	// database with everyone else.
	//
	// Generous on purpose, the same reason the login throttle's numbers are:
	// this bounds a fleet that is compromised, misconfigured, or stuck in a
	// retry storm, not a fleet that is simply large. Agents already batch at
	// 100 events or 1 MB every 30 seconds (AGENT_PROTOCOL §2); a limit an
	// ordinary large deployment can trip during a routine reconnect storm is
	// a limit that gets raised at the first support ticket, which defeats
	// the point of having one.
	IngestRateLimitWindow    = time.Minute
	IngestRateLimitMaxEvents = 250_000

	// IngestRateLimitSoftEvents is the soft backpressure threshold: a tenant
	// whose running window total crosses this, but stays at or under
	// IngestRateLimitMaxEvents, still has its batch accepted and stored in
	// full, but the acknowledgement carries a slow-down hint so the agent
	// paces its spool before the hard cap refuses anything. Set here to 80% of
	// the hard cap -- a margin wide enough that a tenant gets asked to ease off
	// well before it is cut off, and the same proportion whatever the hard cap
	// is overridden to, since the soft default is derived from it rather than
	// pinned to a separate number. Note the soft threshold is always active: a
	// deployment at 80-100% of the hard cap now gets a slow-down hint it did
	// not get before this threshold existed.
	IngestRateLimitSoftEvents = IngestRateLimitMaxEvents * 4 / 5
)

var (
	ErrBatchTooLarge     = errors.New("ingest: batch exceeds the maximum event count")
	ErrEmptyBatch        = errors.New("ingest: batch contains no events")
	ErrIngestRateLimited = errors.New("ingest: tenant is sending events faster than the configured limit")
)

// validChannels and validVerdicts are allowlists. An unrecognised value is
// rejected rather than stored: free-text channels would quietly break every
// policy, dashboard, and report that groups by them.
var validChannels = map[string]bool{
	"usb": true, "print": true, "clipboard": true, "browser_upload": true,
	"email": true, "cloud_sync": true, "network_share": true, "archive": true,
	"screenshot": true, "ai_prompt": true, "file": true, "removable": true,
	"fim": true, "ai_response": true, "code_push": true, "app_launch": true,
	"bluetooth": true, "messaging": true, "rdp": true, "file_transfer": true,
}

var validVerdicts = map[string]bool{
	"allow": true, "log": true, "warn": true, "justify": true,
	"approve": true, "block": true, "quarantine": true, "encrypt": true,
}

// incidentWorthy reports whether a verdict opens an incident under the
// verdict rule: an allowed or merely logged operation is telemetry. It is
// what an event starts with; the policy's own create_incident replaces it
// where that can be trusted (see incident_rule.go). One source of truth with
// the policy package: policy.Verdict.OpensIncidentByDefault.
func incidentWorthy(verdict string) bool { return opensIncidentByDefault(verdict) }

type Clock func() time.Time

type Service struct {
	db  *store.DB
	now Clock
	reg *metrics.Registry
	// notifier announces an incident that opens at high or critical risk;
	// nil-safe, see WithNotifier.
	notifier *notify.Service

	// ingestRateLimitWindow and ingestRateLimitMaxEvents override the
	// per-tenant ingest throttle; zero means the package's defaults. See
	// SetIngestRateLimit.
	ingestRateLimitWindow    time.Duration
	ingestRateLimitMaxEvents int
	// ingestRateLimitSoftEvents overrides the soft backpressure threshold;
	// zero means derive it from the hard cap in effect. See SetIngestQuota.
	ingestRateLimitSoftEvents int

	// webhooks announces incidents this path opens; nil (the default) means
	// nobody has subscribed to anything. See SetWebhooks.
	webhooks *webhooks.Service

	// lake is the optional log-lake sink; nil (the default) makes every lake
	// code path below a no-op, so ingest is unchanged. lakeTiered selects
	// tiered mode over mirror. See SetLake.
	lake       *lake.Sink
	lakeTiered bool
	// evidenceSealer seals match evidence at rest; nil stores it as masked.
	evidenceSealer pki.Sealer

	// incidentRules caches each published bundle's per-policy incident
	// choices; see incident_rule.go.
	incidentRules incidentRuleCache
}

// SetLake wires the optional log lake. Set once at startup, before the first
// batch, like SetWebhooks; a nil sink leaves ingest exactly as it was.
//
// mode is lake.ModeMirror or lake.ModeTiered (anything else is treated as
// mirror; cmd/dssone-server refuses unknown values before getting here).
//
//	mirror  every valid event is also appended to the lake, best effort: a
//	        full buffer or an object-store outage costs lake records, never
//	        ingest, and Postgres is untouched.
//	tiered  events that do not open an incident are written ONLY to the
//	        lake and the batch is not acknowledged until they are durable,
//	        so an outage makes the agent retry rather than lose them. Events
//	        that open one still go to Postgres, and are mirrored to the lake
//	        best effort. Which events open an incident is decided before the
//	        split: the policy's own "Open an incident" choice where it can be
//	        trusted, the verdict rule (warn and stronger) otherwise -- see
//	        incident_rule.go.
func (s *Service) SetLake(sink *lake.Sink, mode string) {
	s.lake = sink
	s.lakeTiered = sink != nil && mode == lake.ModeTiered
}

// SetWebhooks wires outbound notices for incidents opened by ingest. Set
// once at startup, like SetIngestRateLimit; nil-safe at every call site.
func (s *Service) SetWebhooks(w *webhooks.Service) { s.webhooks = w }

// SetEvidenceSealer seals match evidence under the deployment key before it
// is stored. Without one, evidence is stored as the endpoint masked it.
func (s *Service) SetEvidenceSealer(sealer pki.Sealer) { s.evidenceSealer = sealer }

// sealEvidence seals incoming evidence. If sealing fails the evidence is
// dropped, never stored in the clear: the event itself is still recorded.
func (s *Service) sealEvidence(ctx context.Context, ev *store.IncomingEvent) {
	if s.evidenceSealer == nil || len(ev.Evidence) == 0 {
		return
	}
	sealed, err := s.evidenceSealer.Seal(ctx, ev.Evidence)
	if err != nil {
		ev.Evidence = nil
		s.countEvent("evidence_seal_failed")
		return
	}
	ev.Evidence = append(append([]byte{}, store.SealedEvidencePrefix...), sealed...)
}

// New builds the ingest service.
//
// The registry is a required argument rather than an optional setter, and that
// is the whole point: `dssone_events_total` existed as a declared metric name for
// as long as this package has existed and nothing ever incremented it. A
// `WithMetrics` that main.go could forget to call would reproduce exactly that,
// and reproduce it silently. A parameter cannot be forgotten.
//
// Nil panics here, at construction, rather than at the first event. This
// package's instrumentation follows the same rule the metrics package sets out
// for its label guard: a mistake in wiring up observability must fail on the
// developer's machine, not degrade into no observability in production.
func New(db *store.DB, now Clock, reg *metrics.Registry) *Service {
	if now == nil {
		now = time.Now
	}
	if reg == nil {
		panic("ingest: a metrics registry is required; pass metrics.New() in tests")
	}
	s := &Service{db: db, now: now, reg: reg}

	// Publish the outcome series at zero before any event arrives.
	//
	// This registry creates a series on first use, which is the right default
	// and is wrong for exactly this metric. The alert an operator wants is
	// `rate(dssone_events_total{outcome="accepted"}[15m]) == 0`, and in PromQL a
	// comparison against a series that does not exist matches nothing -- so the
	// case it most needs to catch, a deployment where the fleet has never
	// reported at all, would be the one case it stayed silent for. Found by
	// starting the server and scraping it.
	//
	// The rejection reasons are deliberately not pre-published. Their alert is
	// `> 0`, for which an absent series is already the correct answer, and
	// thirteen permanently-zero series would be noise in every dashboard.
	for _, outcome := range []string{"accepted", "duplicate", "rejected"} {
		s.countEventBy(outcome, 0)
	}
	return s
}

// countEvent records one event's outcome.
//
// Deployment-wide and unlabelled by tenant, per the rule in the metrics package:
// a scrape is an infrastructure surface and per-tenant numbers live in the
// product behind authentication.
func (s *Service) countEvent(outcome string) { s.countEventBy(outcome, 1) }

func (s *Service) countEventBy(outcome string, delta float64) {
	s.reg.Counter(metrics.EventsTotal,
		"Events offered by agents, by what happened to them.",
		map[string]string{"outcome": outcome}, delta)
}

// countRejected records why an event was thrown away.
//
// reasonOf, never err.Error(): see rejection.go for what a free-text label would
// let one endpoint do to a scrape.
func (s *Service) countRejected(err error) {
	s.countEvent("rejected")
	s.reg.Counter(metrics.EventsRejected,
		"Events refused at ingest and therefore lost, by reason.",
		map[string]string{"reason": reasonOf(err)}, 1)
}

// SetIngestRateLimit overrides the per-tenant ingest throttle, the same
// override pattern SetLoginRateLimit gives the console session endpoint --
// without it, exercising the "tenant is over its budget" path costs every
// test IngestRateLimitMaxEvents real events.
func (s *Service) SetIngestRateLimit(window time.Duration, maxEvents int) {
	if window > 0 {
		s.ingestRateLimitWindow = window
	}
	if maxEvents > 0 {
		s.ingestRateLimitMaxEvents = maxEvents
	}
}

func (s *Service) ingestRateLimitWindowFor() time.Duration {
	if s.ingestRateLimitWindow > 0 {
		return s.ingestRateLimitWindow
	}
	return IngestRateLimitWindow
}

// IngestRateLimitWindow reports the window currently in effect, honouring
// any SetIngestRateLimit override -- what the HTTP layer builds a
// Retry-After header from, so a test overriding the window for speed does
// not also make the header lie about it.
func (s *Service) IngestRateLimitWindow() time.Duration { return s.ingestRateLimitWindowFor() }

func (s *Service) ingestRateLimitMaxEventsFor() int {
	if s.ingestRateLimitMaxEvents > 0 {
		return s.ingestRateLimitMaxEvents
	}
	return IngestRateLimitMaxEvents
}

// SetIngestQuota sets the per-tenant ingest quota: the hard cap over which a
// batch is refused, and the soft threshold over which a batch is still
// accepted but the tenant is asked to slow down. It is the config entry point
// cmd/dssone-server wires its -ingest-max-events-per-minute flag into.
//
// A separate setter from SetIngestRateLimit rather than a wider signature on
// it, so the throttle tests that already call SetIngestRateLimit(window, max)
// keep compiling unchanged. maxEvents <= 0 leaves the hard cap at its current
// value; softEvents <= 0 derives the soft threshold from the hard cap in
// effect, the same proportion IngestRateLimitSoftEvents sets by default. A
// soft threshold at or above the hard cap would mean "never backpressure,
// only reject", which is a legitimate choice and is left to stand rather than
// clamped.
func (s *Service) SetIngestQuota(maxEvents, softEvents int) {
	if maxEvents > 0 {
		s.ingestRateLimitMaxEvents = maxEvents
	}
	if softEvents > 0 {
		s.ingestRateLimitSoftEvents = softEvents
	}
}

// ingestRateLimitSoftEventsFor is the soft backpressure threshold in effect:
// an explicit override if one was set, otherwise 80% of the hard cap in
// effect -- so overriding only the hard cap (the common case, one flag) moves
// the soft threshold with it rather than leaving it pinned to the package
// default below a lowered cap.
func (s *Service) ingestRateLimitSoftEventsFor() int {
	if s.ingestRateLimitSoftEvents > 0 {
		return s.ingestRateLimitSoftEvents
	}
	// Floor the derived value at 1: with a hard cap of 1, 80% computes to 0 in
	// integer math, and every batch -- even one the cap still admits -- would
	// be flagged for backpressuring. A soft threshold at the cap means "never
	// backpressure, only reject", which is the right answer for such a cap.
	soft := s.ingestRateLimitMaxEventsFor() * 4 / 5
	if soft < 1 {
		soft = 1
	}
	return soft
}

// ingestDecision is checkIngestRateLimit's three-way verdict on a batch.
type ingestDecision int

const (
	// ingestAccept: under the soft threshold, taken with no signal.
	ingestAccept ingestDecision = iota
	// ingestBackpressure: over the soft threshold but at or under the hard
	// cap -- taken and stored in full, with a slow-down hint returned.
	ingestBackpressure
	// ingestReject: over the hard cap -- refused, unacknowledged, still
	// spooled, exactly as before any soft threshold existed.
	ingestReject
)

// checkIngestRateLimit records this batch's size against the tenant's rolling
// budget -- the one per-tenant window counter RecordIngestVolume keeps, not a
// second one -- and classifies the resulting running total into accept,
// backpressure, or reject. The same window total drives both thresholds, so a
// batch can never be counted once for the hard cap and again for the soft one.
//
// Fails open on a store error, the same reasoning checkLoginRateLimit
// documents for the console session endpoint: a rate limiter that fails
// closed on a database hiccup turns a transient outage into ingest loss for
// every tenant on this replica, which is a worse outcome than a few
// unthrottled batches during that same outage.
func (s *Service) checkIngestRateLimit(ctx context.Context, tenantID uuid.UUID, events int) ingestDecision {
	total, err := s.db.RecordIngestVolume(ctx, tenantID, s.ingestRateLimitWindowFor(), s.now(), events)
	if err != nil {
		return ingestAccept
	}
	switch {
	case total > s.ingestRateLimitMaxEventsFor():
		return ingestReject
	case total > s.ingestRateLimitSoftEventsFor():
		return ingestBackpressure
	default:
		return ingestAccept
	}
}

// Ingest stores a batch and returns per-event outcomes.
//
// Partial success is normal and must not cause a full resend, so the acknowledgement
// names every event: accepted, duplicate, or rejected with a reason. An agent
// drops exactly the ones it hears about and keeps the rest spooled.
func (s *Service) Ingest(ctx context.Context, device tenancy.Device, batch protocol.EventBatch) (protocol.BatchAck, error) {
	ack := protocol.BatchAck{Rejected: map[string]string{}}

	if len(batch.Events) == 0 {
		return ack, ErrEmptyBatch
	}
	if len(batch.Events) > MaxBatchSize {
		return ack, fmt.Errorf("%w: %d events", ErrBatchTooLarge, len(batch.Events))
	}

	// Checked before any event is validated or stored, and -- like a storage
	// failure -- never acknowledged: a throttled batch is not the agent's
	// mistake, and telling it to drop events it will be allowed to send a
	// minute later would be a real, permanent loss caused by a temporary
	// condition.
	switch s.checkIngestRateLimit(ctx, device.TenantID, len(batch.Events)) {
	case ingestReject:
		s.reg.Counter(metrics.IngestThrottled,
			"Batches refused because the tenant that sent them was over its per-tenant ingest rate limit.",
			nil, 1)
		s.noteIngestSaturated(ctx, device.TenantID)
		return ack, fmt.Errorf("%w: tenant %s", ErrIngestRateLimited, device.TenantID)
	case ingestBackpressure:
		// Accepted and stored in full -- the loop below runs exactly as it
		// would under ingestAccept -- but the tenant has crossed the soft
		// threshold, so the acknowledgement carries a slow-down signal the
		// HTTP layer turns into a Retry-After hint on the 200. Counted once
		// per backpressured batch, the same granularity IngestThrottled is.
		s.reg.Counter(metrics.IngestBackpressure,
			"Batches accepted in full while the tenant was asked to slow down, over the soft ingest threshold but under the hard cap.",
			nil, 1)
		ack.Backpressure = true
	}

	now := s.now()
	// Refused events are kept in the dead-letter store (0414) so they are not
	// lost without trace. Best effort and after the fact: writing them never
	// fails or slows the batch, and a replay does not capture itself again.
	var dead []store.DeadLetter
	if !isReplay(ctx) {
		defer func() {
			if len(dead) > 0 {
				if err := s.db.AddDeadLetters(context.WithoutCancel(ctx), device.TenantID, dead, now); err != nil {
					slog.Warn("ingest: could not keep refused events in the dead-letter store", "err", err, "count", len(dead))
				}
			}
		}()
	}
	keepDead := func(raw protocol.Event, id string, err error) {
		if isReplay(ctx) {
			return
		}
		body, _ := json.Marshal(raw)
		dead = append(dead, store.DeadLetter{DeviceID: device.DeviceID, EventID: id,
			ReasonCode: reasonOf(err), Message: err.Error(), Raw: body})
	}
	// Guards against a batch that repeats one event id: the database would
	// dedupe it anyway, but reporting it as both accepted and duplicate in the
	// same acknowledgement would be incoherent.
	seen := make(map[string]bool, len(batch.Events))
	// One policy lookup per policy per batch: a burst of a hundred blocks
	// under one rule is a hundred events and one query.
	policySeverities := severityCache{}
	// Same reasoning for the bundle an event names: one read per bundle per
	// batch at most, and none once the service has it cached.
	incidentChoices := batchIncidentRules{}

	// Read once per batch, not per event: it is one row and it does not change
	// between two events that arrived together. A tenant whose row cannot be
	// read falls back to the default rather than failing the batch -- an event
	// scored without the off-hours factor is worth far more than no event.
	hours := DefaultWorkingHours()
	if stored, err := s.db.WorkingHours(ctx, device.TenantID); err == nil {
		hours = workingHoursFrom(stored)
	}

	// Same reasoning: read once per batch, and a tenant whose row cannot be
	// read scores as if nobody were privileged rather than failing the
	// batch -- an event scored without this factor is worth far more than
	// no event.
	privileged := PrivilegedUsers{}
	if identifiers, err := s.db.PrivilegedUsers(ctx, device.TenantID); err == nil {
		privileged = NewPrivilegedUsers(identifiers)
	}
	// Same match rule as a privileged identifier: the whole actor string,
	// lower-cased. A failed read scores as if nobody is leaving.
	leaving := PrivilegedUsers{}
	if emails, err := s.db.HREmails(ctx, device.TenantID); err == nil {
		leaving = NewPrivilegedUsers(emails)
	}
	mcpNames, err := s.db.MCPProcesses(ctx, device.TenantID)
	if err != nil {
		mcpNames = nil
	}
	// Repeat offenders (PRD 4/5): the tenant's window and threshold, read
	// once per batch; each person's count once per batch too.
	repeats := newRepeatCache(ctx, s, device.TenantID)
	// What a connected EDR thinks of this device (PRD Part D 20), read once
	// per batch. A failed read scores as no EDR opinion.
	var edr edrOpinion
	if risk, kind, err := s.db.EDRDeviceRisk(ctx, device.TenantID, device.DeviceID); err == nil {
		edr = edrOpinion{risk: risk, vendor: integrations.VendorName(kind)}
	}

	// Tiered mode only: events destined for the lake and nowhere else.
	var lakeOnly []lake.Record

	for _, raw := range batch.Events {
		id := strings.TrimSpace(raw.EventID)
		if id == "" || len(id) > MaxEventIDLen {
			// Nothing to key the rejection on, so use a positional label.
			ack.Rejected[fmt.Sprintf("<malformed:%d>", len(ack.Rejected))] = "missing or oversized event_id"
			s.countRejected(reject(ReasonBadEventID, "missing or oversized event_id"))
			keepDead(raw, "", reject(ReasonBadEventID, "missing or oversized event_id"))
			continue
		}
		if seen[id] {
			ack.Duplicate = append(ack.Duplicate, id)
			s.countEvent("duplicate")
			continue
		}
		seen[id] = true

		incoming, err := s.validate(device, raw, now)
		if err != nil {
			ack.Rejected[id] = err.Error()
			s.countRejected(err)
			keepDead(raw, id, err)
			continue
		}
		if incoming.PolicyID != nil {
			if sev := policySeverities.lookup(ctx, s.db, device.TenantID, *incoming.PolicyID); sev != "" {
				// The tenant's own setting on the policy outranks both the
				// agent's view and the derived one (envelopeSeverity).
				incoming.Severity, incoming.SeverityDerived = sev, false
			}
		}
		// Whether this event opens an incident, decided before the lake
		// split below routes on it.
		s.applyIncidentChoice(ctx, device.TenantID, &incoming, incidentChoices)

		// The log lake. After validation, so only events that would have been
		// stored are ever offered, and built from the validated form, which
		// has no path to the evidence bytes (lake.Record has no such field).
		var lakeRec lake.Record
		if s.lake != nil {
			lakeRec = lake.FromIncoming(device.TenantID, incoming, now)
			if s.lakeTiered && !incoming.CreateIncident {
				// Telemetry that opens no incident lives only in the lake in
				// tiered mode. Acknowledged here, written durably after the
				// loop; if that write fails Ingest returns an error and the
				// acknowledgement is never sent.
				lakeOnly = append(lakeOnly, lakeRec)
				ack.Accepted = append(ack.Accepted, id)
				s.countEvent("accepted")
				continue
			}
		}

		todayCh, medianCh := actorChannelRate(ctx, s, device.TenantID, incoming)
		s.sealEvidence(ctx, &incoming)
		res, err := s.db.IngestEvent(ctx, device.TenantID, incoming, scorerFor(incoming, raw, hours, privileged, leaving, aiPromptsIncludingThis(ctx, s, device.TenantID, incoming), destinationsInWindow(ctx, s, device.TenantID, incoming), firstDestination(ctx, s, device.TenantID, incoming), firstChannel(ctx, s, device.TenantID, incoming), leavingFileEvents(ctx, s, device.TenantID, incoming, leaving), consumerAI(ctx, s, device.TenantID, incoming), mcpname.Listed(mcpname.Base(incoming.ActorProcess), mcpNames), todayCh, medianCh, repeats.lookup(ctx, s, device.TenantID, incoming.ActorUser), edr))
		if err != nil {
			// A storage failure is ours, not the agent's. Do not acknowledge
			// it: the agent keeps the event spooled and tries again.
			return ack, fmt.Errorf("ingest: store event %s: %w", id, err)
		}

		// Mirror the stored event into the lake, after the database accepted
		// it and not when it was a duplicate, so a retried batch does not
		// write the same event twice. Best effort: Append counts its own
		// drops and its error carries nothing ingest could act on.
		if s.lake != nil && !res.Duplicate {
			_ = s.lake.Append(device.TenantID, lakeRec)
		}

		// Once per incident, not once per event, for both the notification
		// and the webhook below: a burst that adds its hundredth event to an
		// open incident is not news to anyone.
		//
		// And only for news. The incident is stored whatever its age, so the
		// record is complete, but a laptop returning from a month away hands over
		// everything it saw, and announcing each of those as a fresh incident
		// would send a person a page per hour of the month for things they can do
		// nothing about now. See AnnounceMaxAge.
		opened := res.IncidentID != nil && (res.NewIncident || res.Reopened) &&
			now.Sub(incoming.OccurredAt) <= AnnounceMaxAge
		if opened && res.RiskScore >= 60 {
			s.announceIncident(ctx, device.TenantID, incoming, res)
		}

		switch {
		case res.Duplicate:
			ack.Duplicate = append(ack.Duplicate, id)
			s.countEvent("duplicate")
		default:
			ack.Accepted = append(ack.Accepted, id)
			s.countEvent("accepted")
		}

		// The notice carries what the incident list shows about the row --
		// never the path, the matches or the evidence.
		if opened {
			severity := incoming.Severity
			if severity == "" {
				severity = "medium"
			}
			notice := map[string]any{
				"incident_id": res.IncidentID.String(),
				"device_id":   device.DeviceID.String(),
				"channel":     incoming.Channel,
				"severity":    severity,
				"risk_score":  res.RiskScore,
				"risk_band":   string(risk.BandOf(res.RiskScore)),
				"actor_user":  incoming.ActorUser,
				"reopened":    res.Reopened,
				"link":        s.webhooks.Link("/incidents"),
				// The envelope of the event that opened it (PRD 50), so a
				// receiver can tie the incident to the rest of the action.
				"provenance": incoming.Provenance,
			}
			for k, v := range map[string]string{
				"correlation_id": incoming.CorrelationID, "source_component": incoming.SourceComponent,
				"os": incoming.OS, "os_version": incoming.OSVersion,
			} {
				if v != "" {
					notice[k] = v
				}
			}
			s.webhooks.Emit(ctx, device.TenantID, webhooks.EventIncidentCreated, notice)
			// Native tickets and response playbooks run from this row, on
			// the automation worker rather than here (internal/server/
			// automation). A reopen is its own occurrence; a failure to
			// queue is logged, not returned, like the webhook above.
			key := store.TriggerOpened
			if !res.NewIncident {
				key = fmt.Sprintf("reopened:%d", now.UnixNano())
			}
			if err := s.db.EnqueueIncidentAutomation(ctx, device.TenantID, *res.IncidentID, store.TriggerOpened, key); err != nil {
				slog.Warn("ingest: queue incident automation", "incident", res.IncidentID, "err", err)
			}
		}

	}

	// One group-committed write for everything the lake alone is holding. A
	// failure is ours, like a failed IngestEvent: the batch is not
	// acknowledged and the agent retries it (Postgres dedupes the rest).
	if len(lakeOnly) > 0 {
		if err := s.lake.AppendDurable(ctx, device.TenantID, lakeOnly); err != nil {
			return ack, fmt.Errorf("ingest: write %d events to the log lake: %w", len(lakeOnly), err)
		}
	}

	if len(ack.Rejected) == 0 {
		ack.Rejected = nil
	}
	return ack, nil
}

// validate turns a wire event into a storable one, or explains why not.
func (s *Service) validate(device tenancy.Device, ev protocol.Event, now time.Time) (store.IncomingEvent, error) {
	// The device comes from the client certificate. If the agent named one and
	// it disagrees, that is either a bug or an endpoint reporting on another
	// machine's behalf, and neither should be quietly accepted.
	if ev.DeviceID != "" && !strings.EqualFold(ev.DeviceID, device.DeviceID.String()) {
		return store.IncomingEvent{}, reject(ReasonDeviceMismatch,
			"device_id does not match the client certificate")
	}

	if ev.OccurredAt.IsZero() {
		return store.IncomingEvent{}, reject(ReasonNoTimestamp, "occurred_at is missing")
	}
	if ev.OccurredAt.After(now.Add(MaxClockSkew)) {
		return store.IncomingEvent{}, reject(ReasonFutureTimestamp, "occurred_at is in the future")
	}
	if ev.OccurredAt.Before(now.Add(-MaxEventAge)) {
		return store.IncomingEvent{}, reject(ReasonStaleTimestamp,
			"occurred_at is older than events are kept")
	}

	channel := strings.ToLower(strings.TrimSpace(ev.Channel))
	if !validChannels[channel] {
		// The message quotes what the agent sent; the code does not. Only the
		// code reaches the metric.
		return store.IncomingEvent{}, reject(ReasonUnknownChannel,
			fmt.Sprintf("unknown channel %q", truncate(ev.Channel, 32)))
	}

	verdict := strings.ToLower(strings.TrimSpace(ev.Verdict.Action))
	if verdict == "" {
		verdict = "log"
	}
	if !validVerdicts[verdict] {
		return store.IncomingEvent{}, reject(ReasonUnknownVerdict,
			fmt.Sprintf("unknown verdict %q", truncate(ev.Verdict.Action, 32)))
	}

	if len(ev.Object.Path) > MaxPathLen {
		return store.IncomingEvent{}, reject(ReasonPathTooLong, "object path is implausibly long")
	}
	if len(ev.Evidence) > MaxEvidenceLen {
		return store.IncomingEvent{}, reject(ReasonEvidenceTooBig, "evidence exceeds the size limit")
	}
	if len(ev.Matches) > MaxDetectors {
		return store.IncomingEvent{}, reject(ReasonTooManyMatches, "too many detector results")
	}
	if ev.Object.Size < 0 {
		return store.IncomingEvent{}, reject(ReasonNegativeSize, "object size is negative")
	}

	matches, err := encodeMatches(ev.Matches)
	if err != nil {
		return store.IncomingEvent{}, reject(ReasonEncodeFailed, err.Error())
	}
	datasets, err := encodeDatasets(ev.Datasets)
	if err != nil {
		return store.IncomingEvent{}, reject(ReasonEncodeFailed, err.Error())
	}
	fingerprints, err := encodeFingerprints(ev.Fingerprints)
	if err != nil {
		return store.IncomingEvent{}, reject(ReasonEncodeFailed, err.Error())
	}

	incoming := store.IncomingEvent{
		EventID:            strings.TrimSpace(ev.EventID),
		DeviceID:           device.DeviceID,
		OccurredAt:         ev.OccurredAt.UTC(),
		Channel:            channel,
		Operation:          truncate(ev.Operation, MaxStringLen),
		ActorUser:          truncate(ev.Actor.User, MaxStringLen),
		ActorProcess:       truncate(ev.Actor.Process, MaxStringLen),
		UnverifiedMailbox:  truncate(ev.Actor.UnverifiedMailbox, MaxStringLen),
		ObjectPath:         ev.Object.Path,
		ObjectSize:         ev.Object.Size,
		ObjectSHA256:       truncate(ev.Object.SHA256, 128),
		DetectedType:       truncate(ev.Object.DetectedType, MaxStringLen),
		TrueType:           trueType(ev.Object.TrueType),
		Disguised:          ev.Object.Disguised,
		DestinationKind:    truncate(strings.ToLower(ev.Destination.Kind), MaxStringLen),
		DestinationDetail:  destinationDetail(ev.Destination),
		DestinationVID:     protocol.NormaliseUSBID(ev.Destination.VID),
		DestinationPID:     protocol.NormaliseUSBID(ev.Destination.PID),
		DestinationAccount: destinationAccount(ev.Destination.Account),
		Label:              truncate(strings.ToUpper(ev.Classification.Label), 64),
		Confidence:         clamp01(ev.Classification.Confidence),
		UserApplied:        ev.Classification.UserApplied,
		Matches:            matches,
		Datasets:           datasets,
		Fingerprints:       fingerprints,
		Verdict:            verdict,
		Enforced:           ev.Verdict.Enforced,
		// Never true on its own: a decider that stamped it also cleared
		// Enforced, so the stored pair is exactly what the channel did.
		AnsweredByTimeout: ev.Verdict.AnsweredByTimeout,
		Redacted:          ev.Verdict.Redacted,
		Sanitized:         ev.Verdict.Sanitized,
		QuarantineID:      quarantineID(ev.Verdict.QuarantineID),
		QuarantineError:   truncate(ev.Verdict.QuarantineError, 500),
		EncryptedAs:       truncate(ev.Verdict.EncryptedAs, 1024),
		EncryptError:      truncate(ev.Verdict.EncryptError, 500),
		PrintStamped:      ev.PrintStamped && channel == "print", // R9: only a print can be stamped
		PrintPages:        printPages(channel, ev.PrintPages),
		PrintVirtual:      ev.PrintVirtual && channel == "print",
		AgentVersion:      truncate(ev.Agent.Version, 64),
		BundleVersion:     max(0, ev.Agent.BundleVersion),
		Evidence:          ev.Evidence,
		Transcript:        aiTranscript(channel, ev.Transcript),
		Justification:     truncate(strings.TrimSpace(ev.Verdict.Justification), MaxJustificationLen),
		Declined:          ev.Verdict.Declined,
		Approved:          ev.Verdict.Approved,
		// The common envelope (PRD 50). An agent older than schema 2 sends
		// none of it: severity is then derived, provenance is observed (all
		// an endpoint ever reported), OS falls back to the device record in
		// the insert, and the correlation id and source stay empty rather
		// than being invented here.
		EnvelopeSchema:  ev.Schema,
		CorrelationID:   envelopeToken(ev.CorrelationID, MaxCorrelationIDLen),
		SourceComponent: strings.ToLower(envelopeToken(ev.SourceComponent, MaxSourceComponentLen)),
		OS:              envelopeToken(strings.ToLower(ev.OS), 32),
		OSVersion:       truncate(ev.OSVersion, 128),
		Provenance:      agentProvenance(ev.Provenance),
		CreateIncident:  incidentWorthy(verdict),
	}

	incoming.Severity, incoming.SeverityDerived = envelopeSeverity(ev.Severity, verdict, ev.Classification.Label)
	// Policy context and label source (PRD 3.2, 1.4): checked, never trusted.
	applyEventLifecycle(&incoming, ev)

	if id, err := uuid.Parse(ev.Verdict.PolicyID); err == nil {
		incoming.PolicyID = &id
	}
	if ev.Verdict.PolicyVersion > 0 {
		v := ev.Verdict.PolicyVersion
		incoming.PolicyVersion = &v
	}

	incoming.DedupeKey = dedupeKey(incoming)
	return incoming, nil
}

// IncidentWindow is how long events group into one incident.
//
// One user copying four hundred files must produce one incident, not four
// hundred. An hour is long enough to swallow a burst and short enough that a
// campaign spanning a week shows as a series an analyst can see progressing.
const IncidentWindow = time.Hour

// dedupeKey groups related events.
//
// The window bucket is part of the key rather than a lookup condition because
// incidents are unique on it: a new hour is a new incident, automatically, with
// no read-modify-write to race on.
func dedupeKey(ev store.IncomingEvent) string {
	bucket := ev.OccurredAt.Truncate(IncidentWindow).Unix()

	policy := ""
	if ev.PolicyID != nil {
		policy = ev.PolicyID.String()
	}

	h := sha256.New()
	for _, part := range []string{
		ev.DeviceID.String(), ev.ActorUser, ev.Channel, policy, ev.Label,
	} {
		h.Write([]byte(part))
		h.Write([]byte{0}) // separator, so "ab"+"c" and "a"+"bc" differ
	}
	return fmt.Sprintf("v1:%s:%d", hex.EncodeToString(h.Sum(nil))[:32], bucket)
}

// aiPromptsIncludingThis is previous AI prompts in the hour plus this one.
// A count that cannot be read stays zero, which the score treats as unknown.
func aiPromptsIncludingThis(ctx context.Context, s *Service, tenantID uuid.UUID, ev store.IncomingEvent) int {
	if !strings.EqualFold(ev.Channel, "ai_prompt") || strings.TrimSpace(ev.ActorUser) == "" {
		return 0
	}
	since := ev.OccurredAt.Add(-time.Hour)
	n, err := s.db.AIPromptsSince(ctx, tenantID, ev.ActorUser, since)
	if err != nil {
		return 0
	}
	return n + 1
}

func aiTranscript(channel, text string) string {
	if channel != "ai_prompt" && channel != "ai_response" {
		return ""
	}
	if text == "" || len(text) > 4096 {
		return ""
	}
	return text
}

func consumerAI(ctx context.Context, s *Service, tenantID uuid.UUID, ev store.IncomingEvent) bool {
	if !strings.EqualFold(ev.Channel, "ai_prompt") {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(ev.DestinationDetail))
	if host == "" {
		return false
	}
	tier, err := s.db.AIHostTierFor(ctx, tenantID, host)
	return err == nil && tier == "consumer"
}

// scorerFor returns the risk function for an event. It runs inside the ingest
// transaction with the incident's running count, so volume is reflected.
func destinationsInWindow(ctx context.Context, s *Service, tenantID uuid.UUID, ev store.IncomingEvent) int {
	switch strings.ToLower(ev.Channel) {
	case "browser_upload", "ai_prompt", "ai_response":
	default:
		return 0
	}
	if strings.TrimSpace(ev.ActorUser) == "" {
		return 0
	}
	n, err := s.db.DistinctDestinations(ctx, tenantID, ev.ActorUser, strings.TrimSpace(ev.DestinationDetail), ev.OccurredAt.Add(-10*time.Minute))
	if err != nil {
		return 0
	}
	return n
}

// firstDestination is true only when the lookup ran and found no earlier event.
// A lookup that fails is false, which adds no points.
func firstDestination(ctx context.Context, s *Service, tenantID uuid.UUID, ev store.IncomingEvent) bool {
	switch strings.ToLower(ev.Channel) {
	case "browser_upload", "ai_prompt", "ai_response":
	default:
		return false
	}
	actor := strings.TrimSpace(ev.ActorUser)
	dest := strings.TrimSpace(ev.DestinationDetail)
	if actor == "" || dest == "" {
		return false
	}
	n, err := s.db.ClaimFirstSeen(ctx, tenantID, "destination", actor, dest, ev.OccurredAt)
	return err == nil && n
}

// firstChannel is true only when this channel is watched and the lookup
// found no earlier event. A lookup that fails is false.
func firstChannel(ctx context.Context, s *Service, tenantID uuid.UUID, ev store.IncomingEvent) bool {
	if !risk.CountsAsFirstChannel(ev.Channel) || strings.TrimSpace(ev.ActorUser) == "" {
		return false
	}
	first, err := s.db.ClaimFirstSeen(ctx, tenantID, "channel", ev.ActorUser, strings.ToLower(ev.Channel), ev.OccurredAt)
	return err == nil && first
}

// leavingFileEvents is previous file events in the hour plus this one, and
// only for a person on the leaving list. A count that cannot be read stays
// zero, which the score treats as unknown.
func leavingFileEvents(ctx context.Context, s *Service, tenantID uuid.UUID, ev store.IncomingEvent, leaving PrivilegedUsers) int {
	if !strings.EqualFold(ev.Channel, "file") || strings.TrimSpace(ev.ActorUser) == "" || !leaving.Matches(ev.ActorUser) {
		return 0
	}
	n, err := s.db.FileEventsSince(ctx, tenantID, ev.ActorUser, ev.OccurredAt.Add(-time.Hour))
	if err != nil {
		return 0
	}
	return n + 1
}

func secretMatch(matches []protocol.MatchSummary) bool {
	for _, m := range matches {
		if secretdet.Present(m.Detector, m.Count) {
			return true
		}
	}
	return false
}

func actorChannelRate(ctx context.Context, s *Service, tenantID uuid.UUID, ev store.IncomingEvent) (today int, median float64) {
	actor := strings.TrimSpace(ev.ActorUser)
	if actor == "" || !risk.CountsAsFirstChannel(ev.Channel) {
		return 0, 0
	}
	n, med, err := s.db.ActorChannelRate(ctx, tenantID, actor, strings.ToLower(ev.Channel), time.Now())
	if err != nil {
		// Fail open, but visibly: a lookup error is counted, not scored as 0 (R4).
		s.reg.Counter(metrics.RiskLookupFailures,
			"Risk-scoring lookups that failed and were scored as no history.",
			map[string]string{"lookup": "channel_rate"}, 1)
		return 0, 0
	}
	// Include the event being scored in today's count.
	return n + 1, med
}

// edrOpinion is a connected EDR's risk for the device and who said so.
type edrOpinion struct{ risk, vendor string }

func scorerFor(ev store.IncomingEvent, raw protocol.Event, hours WorkingHours, privileged, leaving PrivilegedUsers, aiPrompts, destinations int, first, firstCh bool, fileEvents int, consumer, mcp bool, channelToday int, channelMedian float64, repeat repeatInfo, edr edrOpinion) store.ScoreFunc {
	return func(eventCount int) (int, json.RawMessage) {
		result := risk.Score(risk.Input{
			Label:                 ev.Label,
			Channel:               ev.Channel,
			Destination:           ev.DestinationKind,
			Verdict:               ev.Verdict,
			Monitored:             !ev.Enforced,
			EventCount:            eventCount,
			ExactRecords:          datasetRecords(raw.Datasets),
			OffHours:              hours.IsOutside(ev.OccurredAt),
			PrivilegedUser:        privileged.Matches(ev.ActorUser),
			Leaving:               leaving.Matches(ev.ActorUser),
			AIPromptsInHour:       aiPrompts,
			DestinationsInWindow:  destinations,
			FirstDestination:      first,
			FirstChannel:          firstCh,
			FileEventsInHour:      fileEvents,
			SecretMatch:           secretMatch(raw.Matches),
			ConsumerAI:            consumer,
			MCPProcess:            mcp,
			ActorChannelToday:     channelToday,
			ActorChannelMedian14d: channelMedian,
			RepeatIncidents:       repeat.incidents,
			RepeatThreshold:       repeat.threshold,
			RepeatWindowDays:      repeat.windowDays,
			EDRRisk:               edr.risk,
			EDRVendor:             edr.vendor,
		})

		// Marshalling cannot fail for this shape, and a scoring error must not
		// reject an event that is otherwise good. The score still stands; only
		// its explanation is lost, which is the right thing to lose.
		body, err := json.Marshal(result.Factors)
		if err != nil {
			return result.Score, nil
		}
		return result.Score, body
	}
}

func severityFor(verdict, label string) string {
	switch verdict {
	case "block", "quarantine":
		return "high"
	case "warn", "justify", "approve", "encrypt":
		if strings.EqualFold(label, "RESTRICTED") || strings.EqualFold(label, "HIGHLY_RESTRICTED") {
			return "high"
		}
		return "medium"
	default:
		return "low"
	}
}

// EncodeMatches is encodeMatches for callers outside ingest that must write
// or read events.matches in exactly the stored form -- tests seeding events
// through the store, so a reader expecting another form fails there.
func EncodeMatches(in []protocol.MatchSummary) (json.RawMessage, error) {
	return encodeMatches(in)
}

// encodeMatches flattens detector summaries into an object keyed by detector,
// which is what every dashboard query wants and what an array of objects makes
// awkward.
func encodeMatches(in []protocol.MatchSummary) (json.RawMessage, error) {
	if len(in) == 0 {
		return json.RawMessage("{}"), nil
	}

	out := make(map[string]map[string]any, len(in))
	for _, m := range in {
		name := truncate(strings.ToLower(strings.TrimSpace(m.Detector)), 64)
		if name == "" || m.Count <= 0 {
			continue
		}
		out[name] = map[string]any{
			"count":      m.Count,
			"confidence": clamp01(m.Confidence),
		}
	}

	body, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode detector results: %w", err)
	}
	return body, nil
}

// destinationDetail is the one human-readable string that names the
// destination: a hostname for an upload, a serial for a stick, a path for a
// copy. Which one it holds is implied by destination_kind beside it and not
// recorded separately, which is a limitation worth stating -- a reader has to
// know the kind to know what it is looking at.
//
// The vendor and product ids deliberately do not come through here. They are
// their own columns (0025), because a device with no serial has no detail at
// all and its vendor is then the only identity the event carries.
func destinationDetail(d protocol.Destination) string {
	for _, candidate := range []string{d.Domain, d.Serial, d.Path, d.Volume} {
		if candidate != "" {
			return truncate(candidate, MaxStringLen)
		}
	}
	return ""
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func clamp01(f float64) float64 {
	switch {
	case f < 0:
		return 0
	case f > 1:
		return 1
	default:
		return f
	}
}

// MaxDatasetHits bounds how many exact-match results one event may carry.
//
// A tenant has a handful of indexed datasets, not hundreds, and the agent is
// the one place a value could be inflated -- so the ceiling is here rather than
// trusted to the sender.
const MaxDatasetHits = 32

// encodeDatasets normalises exact-match results for storage.
//
// Kept as an array rather than flattened into an object like matches, because
// the console and the risk model both want them ordered and a dataset name is
// tenant-chosen free text: as an object key it would collide with whatever else
// a future schema puts there.
func encodeDatasets(in []protocol.DatasetHit) (json.RawMessage, error) {
	if len(in) == 0 {
		return json.RawMessage("[]"), nil
	}
	if len(in) > MaxDatasetHits {
		in = in[:MaxDatasetHits]
	}

	out := make([]map[string]any, 0, len(in))
	for _, d := range in {
		name := truncate(strings.ToLower(strings.TrimSpace(d.Dataset)), 64)
		// A hit with no records is not a hit. Storing it would put a dataset
		// name on an event that did not match it, which reads in the console as
		// "this file contains our customers" and is false.
		if name == "" || d.Records <= 0 {
			continue
		}
		out = append(out, map[string]any{
			"dataset": name,
			"records": d.Records,
			"fields":  d.Fields,
		})
	}

	body, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode dataset results: %w", err)
	}
	return body, nil
}

// MaxFingerprintHits bounds how many document-fingerprint results one event
// may carry. Same reasoning as MaxDatasetHits: a tenant has a handful of
// reference documents, not hundreds, and the ceiling is here rather than
// trusted to the sender.
const MaxFingerprintHits = 32

// encodeFingerprints normalises document-fingerprint results for storage.
// encodeDatasets' own shape and reasoning, for the other exact-content
// match: an array, not an object, for the same reason a fingerprint name is
// tenant-chosen free text.
func encodeFingerprints(in []protocol.FingerprintHit) (json.RawMessage, error) {
	if len(in) == 0 {
		return json.RawMessage("[]"), nil
	}
	if len(in) > MaxFingerprintHits {
		in = in[:MaxFingerprintHits]
	}

	out := make([]map[string]any, 0, len(in))
	for _, f := range in {
		name := truncate(strings.ToLower(strings.TrimSpace(f.Name)), 64)
		// A hit with nothing matched is not a hit -- the same reasoning
		// encodeDatasets applies to a zero-record dataset hit.
		if name == "" || f.Matched <= 0 {
			continue
		}
		out = append(out, map[string]any{
			"name":       name,
			"matched":    f.Matched,
			"total":      f.Total,
			"similarity": clamp01(f.Similarity),
		})
	}

	body, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode fingerprint results: %w", err)
	}
	return body, nil
}

// datasetRecords totals the exact-match records on an event, for scoring.
func datasetRecords(in []protocol.DatasetHit) int {
	total := 0
	for _, d := range in {
		if d.Records > 0 {
			total += d.Records
		}
	}
	return total
}

// KnownChannel and KnownVerdict expose the ingest allowlists.
//
// The console's event filter asks the same question this package answers on the
// way in -- what can legitimately appear in that column -- so it reads the same
// list rather than keeping a second one that would drift. A filter offering a
// channel ingest rejects, or missing one it accepts, is a search that lies.
func KnownChannel(s string) bool { return validChannels[s] }

// KnownVerdict reports whether a verdict can appear on a stored event.
func KnownVerdict(s string) bool { return validVerdicts[s] }

// Channels and Verdicts list the allowlists, sorted, for a client that wants to
// populate a filter without hard-coding them.
func Channels() []string { return sortedKeys(validChannels) }

// Verdicts lists every verdict a stored event may carry.
func Verdicts() []string { return sortedKeys(validVerdicts) }

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// destinationAccount keeps the endpoint's account classification when it is
// one of the two words policy.ClassifyAccount produces, and drops anything
// else to "" (unknown). Dropped rather than rejected: the account is context
// for an analyst, not part of what decided the event, and refusing a whole
// event over a word a newer agent might send would lose the detection.
func destinationAccount(raw string) string {
	switch a := strings.ToLower(strings.TrimSpace(raw)); a {
	case policy.AccountPersonal, policy.AccountCorporate:
		return a
	}
	return ""
}

// printPages keeps a page count on a print event, within the column's
// range; any other channel has no pages.
func printPages(channel string, pages int) int {
	if channel != "print" || pages <= 0 {
		return 0
	}
	return min(pages, 1000000)
}

// trueType keeps only a type from the agent's closed vocabulary
// (extract.TrueTypes): anything else an endpoint sends is dropped rather
// than stored, so the column only ever says something a policy could match.
func trueType(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if extract.KnownTrueType(t) {
		return t
	}
	return ""
}

// quarantineID keeps only a well-formed vault id (32 hex characters); the
// console builds a release URL from it.
func quarantineID(id string) string {
	if len(id) != 32 {
		return ""
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return id
}
