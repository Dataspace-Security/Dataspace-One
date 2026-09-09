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
	"strings"
	"time"

	"github.com/dataspace-security/dlp/internal/protocol"
	"github.com/dataspace-security/dlp/internal/server/risk"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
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
	// MaxClockSkew is how far ahead of the server an event may claim to be.
	// Endpoint clocks drift; they do not drift by an hour.
	MaxClockSkew = time.Hour
	// MaxEventAge bounds how far back an event may be dated. The agent spool
	// holds at most seven days (AGENT_PROTOCOL §4), so anything older is a
	// broken clock or a replay of captured traffic, not a late delivery.
	MaxEventAge = 30 * 24 * time.Hour
)

var (
	ErrBatchTooLarge = errors.New("ingest: batch exceeds the maximum event count")
	ErrEmptyBatch    = errors.New("ingest: batch contains no events")
)

// validChannels and validVerdicts are allowlists. An unrecognised value is
// rejected rather than stored: free-text channels would quietly break every
// policy, dashboard, and report that groups by them.
var validChannels = map[string]bool{
	"usb": true, "print": true, "clipboard": true, "browser_upload": true,
	"email": true, "cloud_sync": true, "network_share": true, "archive": true,
	"screenshot": true, "ai_prompt": true, "file": true, "removable": true,
}

var validVerdicts = map[string]bool{
	"allow": true, "log": true, "warn": true, "justify": true,
	"approve": true, "block": true, "quarantine": true, "encrypt": true,
}

// incidentWorthy verdicts are the ones that produce an incident. An allowed or
// merely logged operation is telemetry; it becomes an incident only through
// correlation rules that do not exist yet.
var incidentWorthy = map[string]bool{
	"warn": true, "justify": true, "approve": true,
	"block": true, "quarantine": true, "encrypt": true,
}

type Clock func() time.Time

type Service struct {
	db  *store.DB
	now Clock
}

func New(db *store.DB, now Clock) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, now: now}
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

	now := s.now()
	// Guards against a batch that repeats one event id: the database would
	// dedupe it anyway, but reporting it as both accepted and duplicate in the
	// same acknowledgement would be incoherent.
	seen := make(map[string]bool, len(batch.Events))

	for _, raw := range batch.Events {
		id := strings.TrimSpace(raw.EventID)
		if id == "" || len(id) > MaxEventIDLen {
			// Nothing to key the rejection on, so use a positional label.
			ack.Rejected[fmt.Sprintf("<malformed:%d>", len(ack.Rejected))] = "missing or oversized event_id"
			continue
		}
		if seen[id] {
			ack.Duplicate = append(ack.Duplicate, id)
			continue
		}
		seen[id] = true

		incoming, err := s.validate(device, raw, now)
		if err != nil {
			ack.Rejected[id] = err.Error()
			continue
		}

		res, err := s.db.IngestEvent(ctx, device.TenantID, incoming, scorerFor(incoming))
		if err != nil {
			// A storage failure is ours, not the agent's. Do not acknowledge
			// it: the agent keeps the event spooled and tries again.
			return ack, fmt.Errorf("ingest: store event %s: %w", id, err)
		}

		switch {
		case res.Duplicate:
			ack.Duplicate = append(ack.Duplicate, id)
		default:
			ack.Accepted = append(ack.Accepted, id)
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
		return store.IncomingEvent{}, errors.New("device_id does not match the client certificate")
	}

	if ev.OccurredAt.IsZero() {
		return store.IncomingEvent{}, errors.New("occurred_at is missing")
	}
	if ev.OccurredAt.After(now.Add(MaxClockSkew)) {
		return store.IncomingEvent{}, errors.New("occurred_at is in the future")
	}
	if ev.OccurredAt.Before(now.Add(-MaxEventAge)) {
		return store.IncomingEvent{}, errors.New("occurred_at is older than the retention window")
	}

	channel := strings.ToLower(strings.TrimSpace(ev.Channel))
	if !validChannels[channel] {
		return store.IncomingEvent{}, fmt.Errorf("unknown channel %q", truncate(ev.Channel, 32))
	}

	verdict := strings.ToLower(strings.TrimSpace(ev.Verdict.Action))
	if verdict == "" {
		verdict = "log"
	}
	if !validVerdicts[verdict] {
		return store.IncomingEvent{}, fmt.Errorf("unknown verdict %q", truncate(ev.Verdict.Action, 32))
	}

	if len(ev.Object.Path) > MaxPathLen {
		return store.IncomingEvent{}, errors.New("object path is implausibly long")
	}
	if len(ev.Evidence) > MaxEvidenceLen {
		return store.IncomingEvent{}, errors.New("evidence exceeds the size limit")
	}
	if len(ev.Matches) > MaxDetectors {
		return store.IncomingEvent{}, errors.New("too many detector results")
	}
	if ev.Object.Size < 0 {
		return store.IncomingEvent{}, errors.New("object size is negative")
	}

	matches, err := encodeMatches(ev.Matches)
	if err != nil {
		return store.IncomingEvent{}, err
	}

	incoming := store.IncomingEvent{
		EventID:           strings.TrimSpace(ev.EventID),
		DeviceID:          device.DeviceID,
		OccurredAt:        ev.OccurredAt.UTC(),
		Channel:           channel,
		Operation:         truncate(ev.Operation, MaxStringLen),
		ActorUser:         truncate(ev.Actor.User, MaxStringLen),
		ActorProcess:      truncate(ev.Actor.Process, MaxStringLen),
		ObjectPath:        ev.Object.Path,
		ObjectSize:        ev.Object.Size,
		ObjectSHA256:      truncate(ev.Object.SHA256, 128),
		DetectedType:      truncate(ev.Object.DetectedType, MaxStringLen),
		DestinationKind:   truncate(strings.ToLower(ev.Destination.Kind), MaxStringLen),
		DestinationDetail: destinationDetail(ev.Destination),
		Label:             truncate(strings.ToUpper(ev.Classification.Label), 64),
		Confidence:        clamp01(ev.Classification.Confidence),
		Matches:           matches,
		Verdict:           verdict,
		Enforced:          ev.Verdict.Enforced,
		AgentVersion:      truncate(ev.Agent.Version, 64),
		Evidence:          ev.Evidence,
		Severity:          severityFor(verdict, ev.Classification.Label),
		CreateIncident:    incidentWorthy[verdict],
	}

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

// scorerFor returns the risk function for an event. It runs inside the ingest
// transaction with the incident's running count, so volume is reflected.
func scorerFor(ev store.IncomingEvent) store.ScoreFunc {
	return func(eventCount int) int {
		return risk.Score(risk.Input{
			Label:       ev.Label,
			Channel:     ev.Channel,
			Destination: ev.DestinationKind,
			Verdict:     ev.Verdict,
			EventCount:  eventCount,
		}).Score
	}
}

func severityFor(verdict, label string) string {
	switch verdict {
	case "block", "quarantine":
		return "high"
	case "warn", "justify", "approve", "encrypt":
		if strings.EqualFold(label, "RESTRICTED") {
			return "high"
		}
		return "medium"
	default:
		return "low"
	}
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
