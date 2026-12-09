// Package mailcheck answers the DSS ONE Outlook add-in: is this message, about
// to be sent, allowed by the tenant's email policies?
//
// The add-in runs inside Outlook (desktop, the new Outlook and Outlook on the
// web) through Smart Alerts: Outlook calls it on send, it posts the subject,
// body and attachments here, and it shows the answer -- block, warn, or "send
// anyway with a reason" -- before the message leaves. See
// web/outlook-addin/ and docs/deploy/outlook-addin.md.
//
// # The same decision as the endpoint
//
// Nothing here is a second evaluator. The message becomes an ordinary
// observation on the email channel and runs through internal/agent/decision
// -- the endpoint's own pipeline: content extraction, the detection engine
// with the tenant's content pack and custom detectors, exact data matching,
// document fingerprints, recipients classified against the corporate
// domains, and policy.Evaluate over the tenant's rollout-gated bundle -- the
// same newest bundle the add-in's own ring may receive that the endpoints
// there run. A rule that blocks a PAN to an outside recipient in Gmail
// blocks it in Outlook for the same reason, with the same message.
//
// The rollout gate matters because a bundle can be signed and not yet in
// force for everyone: it is still moving through the rings, halted, or
// waiting in the pilot ring. Until it has reached a device's ring, the
// endpoints in that ring still run the last bundle that reached it. Serving
// the add-in the raw newest bundle would make mail enforce content the
// endpoints have not been given -- a block rule would stop a send that the
// recipient's own machine is still logging. The add-in therefore resolves the
// stand-in device's ring and enforces the rollout-gated bundle for that ring,
// exactly the way the endpoints do.
//
// The event it produces is recorded through ingest, exactly as an agent's
// would be, against the tenant's stand-in "Outlook add-in" device. Only
// messages a policy matched, or that carry confidential or restricted data,
// are recorded: every message the organisation sends is not a policy event,
// and recording each one would be watching people rather than data.
//
// # The mailbox is a claim, not an identity
//
// The add-in authenticates with one token per tenant, and that token is in
// the manifest every mailbox loads: anyone on the tenant's staff can read it
// and post a check naming any mailbox they like. Nothing the add-in sends is
// an identity the server can verify -- it sends no Exchange or Entra token,
// and verifying one would be a separate integration (an app registration,
// the tenant's signing keys, audience checks) that this package does not
// pretend to have.
//
// So the mailbox is never the event's user. In a DLP product the user on an
// event is who an incident is opened against, and a forged sender would put
// a real colleague in the incident queue. The event is recorded with no user
// and the claimed address beside it, as protocol.Actor.UnverifiedMailbox,
// which the console shows as "unverified mailbox: <address>"; any incident
// the event opens therefore names nobody. The policy still evaluates against
// the claimed mailbox, so a rule scoped to a person decides an honest send
// the same way: the add-in is cooperative (whoever controls the client can
// simply not send a check), so the verdict is the add-in's to act on, not
// evidence about anyone.
package mailcheck

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Limits on one check.
const (
	// MaxRequestBytes bounds the JSON body the add-in may post. The add-in
	// itself sends no attachment over MaxAttachmentBytes, and at most
	// MaxAttachments of them.
	MaxRequestBytes = 24 << 20
	// MaxAttachmentBytes is the largest attachment inspected, decoded.
	MaxAttachmentBytes = 5 << 20
	// MaxAttachments is how many attachments one message may carry in.
	MaxAttachments = 10
	// MaxInspectBytes bounds the text inspected, subject, body and
	// attachments together -- the endpoint's own default.
	MaxInspectBytes = decision.DefaultMaxInspectBytes
	// MaxConcurrentPerTenant bounds the checks one tenant runs at once. The
	// token is in every mailbox's add-in, so it is not a secret from the
	// tenant's own staff; this keeps one of them from making the server scan
	// without end.
	MaxConcurrentPerTenant = 8
	// AgentVersion is what the events this package records carry as the
	// reporting agent's version.
	AgentVersion = "outlook-addin"
)

// Verdicts the add-in acts on.
const (
	VerdictAllow   = "allow"
	VerdictWarn    = "warn"
	VerdictJustify = "justify"
	VerdictBlock   = "block"
)

var (
	ErrTooMany = errors.New("mailcheck: too many checks in flight for this tenant")
	ErrInvalid = errors.New("mailcheck: invalid request")
)

// Attachment is one file attached to the message.
type Attachment struct {
	Name string `json:"name"`
	// Content is base64 of the file. Empty when the add-in did not send it
	// (too large, or not a file Outlook would hand over); the name is still
	// recorded.
	Content string `json:"content,omitempty"`
	Size    int64  `json:"size,omitempty"`
}

// Request is what the add-in posts.
type Request struct {
	// Mailbox is the address of the mailbox sending, as Outlook reports it
	// to the add-in. Unverified: any holder of the tenant's token can post
	// any address, so it is recorded as the event's unverified mailbox and
	// never as its user (see the package note).
	Mailbox string `json:"mailbox"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
	// Recipients are the domains the message is addressed to (To, Cc and
	// Bcc). The add-in cuts addresses to domains before posting; anything
	// else arriving is cut again here.
	Recipients  []string     `json:"recipients"`
	Attachments []Attachment `json:"attachments,omitempty"`
	// Justification is the reason the person gave, on the second post of a
	// message whose first answer was justify.
	Justification string `json:"justification,omitempty"`
}

// Response is what the add-in shows.
type Response struct {
	Verdict string `json:"verdict"`
	// Allow is whether the message may be sent now.
	Allow   bool   `json:"allow"`
	Message string `json:"message,omitempty"`
	// What the person is told about the deciding policy, as the browser
	// extension tells it.
	PolicyName string   `json:"policy_name,omitempty"`
	DataTypes  []string `json:"data_types,omitempty"`
	Instead    string   `json:"instead,omitempty"`
	// Reasons are the business reasons a justify prompt offers.
	Reasons []string `json:"reasons,omitempty"`
	// Recorded says an event was recorded for this check.
	Recorded bool `json:"recorded"`
}

// BundleSource is the tenant's compiled bundle the add-in may enforce.
//
// It is LatestForRing, not Latest: the add-in must enforce the same
// rollout-gated bundle the endpoints in the add-in's own device ring receive. A
// bundle that is still rolling out, or halted, or sitting in the pilot ring, is
// not yet in force for the whole tenant; serving it to the add-in anyway would
// block mail on content the endpoints have not been given. See the package note.
type BundleSource interface {
	// LatestForRing returns the newest bundle a device in `ring` may receive,
	// the tenant-wide bundle (the add-in device group is nil) when none.
	LatestForRing(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, ring int16) (policy.SignedBundle, error)
}

// RingResolver reports which rollout ring a device sits in, so the add-in can
// gate its bundle the way the endpoints do. store.DB implements it.
type RingResolver interface {
	DeviceRing(ctx context.Context, tenantID, deviceID uuid.UUID) (int16, error)
}

// Recorder takes the event a check produced. ingest.Service implements it.
type Recorder interface {
	Ingest(ctx context.Context, device tenancy.Device, batch protocol.EventBatch) (protocol.BatchAck, error)
}

// Service checks messages.
type Service struct {
	bundles BundleSource
	rings   RingResolver
	record  Recorder
	now     func() time.Time

	mu    sync.Mutex
	loops map[uuid.UUID]tenantLoop
	busy  map[uuid.UUID]int
}

// tenantLoop is a decision loop over one bundle version, reused so the
// detector set is built when the tenant's content changes rather than on
// every message.
type tenantLoop struct {
	version int64
	loop    *decision.Loop
}

// New builds a Service. rings reports a device's rollout ring so the add-in
// serves the rollout-gated bundle the endpoints in that ring receive; a nil
// rings serves the general-population bundle (every completed rollout), which
// is the strictest position an add-in may take.
func New(bundles BundleSource, rings RingResolver, record Recorder, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{bundles: bundles, rings: rings, record: record, now: now,
		loops: map[uuid.UUID]tenantLoop{}, busy: map[uuid.UUID]int{}}
}

// Check evaluates one message for the tenant and add-in device the token
// named.
func (s *Service) Check(ctx context.Context, who store.MailAddinPrincipal, req Request) (Response, error) {
	if !s.acquire(who.TenantID) {
		return Response{}, ErrTooMany
	}
	defer s.release(who.TenantID)

	obs, err := observation(req, s.now())
	if err != nil {
		return Response{}, err
	}
	loop, err := s.loopFor(ctx, who)
	if err != nil {
		return Response{}, err
	}
	result, err := loop.Evaluate(obs)
	if err != nil {
		return Response{}, fmt.Errorf("mailcheck: evaluate: %w", err)
	}

	out := answer(result, req.Justification != "")
	// A justify nobody has answered yet is not recorded: the person may
	// still send it with a reason, which is recorded then, once.
	if out.Verdict == VerdictJustify || !worthRecording(result) {
		return out, nil
	}
	ev := unattributed(result.Event)
	ack, err := s.record.Ingest(ctx, tenancy.Device{TenantID: who.TenantID, DeviceID: who.DeviceID},
		protocol.EventBatch{Events: []protocol.Event{ev}})
	if err != nil {
		// The message is still answered: failing to record is ours, and
		// refusing a send because of it would make a database outage a mail
		// outage. The caller logs it.
		return out, fmt.Errorf("mailcheck: record: %w", err)
	}
	out.Recorded = len(ack.Accepted) > 0 || len(ack.Duplicate) > 0
	return out, nil
}

// unattributed moves the claimed mailbox off the event's user and into its
// unverified mailbox, so the recorded event -- and any incident it opens --
// names nobody on the strength of an address the caller chose.
func unattributed(ev protocol.Event) protocol.Event {
	ev.Actor.UnverifiedMailbox = ev.Actor.User
	ev.Actor.User = ""
	ev.Actor.SID = ""
	return ev
}

// observation turns the add-in's post into the email channel's observation.
// Its Actor.User is the claimed mailbox, for the policy to evaluate against;
// Check takes it off the event before recording (unattributed).
func observation(req Request, now time.Time) (collector.Observation, error) {
	mailbox := strings.TrimSpace(req.Mailbox)
	if len(mailbox) > 320 || !strings.Contains(mailbox, "@") {
		return collector.Observation{}, fmt.Errorf("%w: mailbox is not an address", ErrInvalid)
	}
	if len(req.Attachments) > MaxAttachments {
		return collector.Observation{}, fmt.Errorf("%w: more than %d attachments", ErrInvalid, MaxAttachments)
	}

	var text strings.Builder
	write := func(s string) {
		if room := MaxInspectBytes - text.Len(); room > 0 {
			if len(s) > room {
				s = s[:room]
			}
			text.WriteString(s)
		}
	}
	write(req.Subject)
	write("\n\n")
	write(req.Body)

	var names []string
	var size int64
	for _, a := range req.Attachments {
		name := clip(strings.TrimSpace(a.Name), 255)
		names = append(names, name)
		if a.Content == "" {
			size += max(a.Size, 0)
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(a.Content)
		if err != nil {
			return collector.Observation{}, fmt.Errorf("%w: attachment %q is not base64", ErrInvalid, name)
		}
		if len(raw) > MaxAttachmentBytes {
			raw = raw[:MaxAttachmentBytes]
		}
		size += int64(len(raw))
		write("\n\n")
		write(attachmentText(raw, MaxInspectBytes-text.Len()))
	}
	size += int64(len(req.Subject) + len(req.Body))

	_, domain, _ := strings.Cut(strings.ToLower(mailbox), "@")
	return collector.Observation{
		Channel:    collector.ChannelEmail,
		Operation:  collector.OpSend,
		OccurredAt: now.UTC(),
		Source:     "mail_addin",
		Actor:      collector.Actor{User: mailbox, Process: "outlook"},
		Object: collector.Object{
			// The attachments' names, which is what an analyst needs to find
			// the message in the sender's Sent Items. Never the subject:
			// events carry no content.
			Path: clip(strings.Join(names, ", "), 1024),
			Size: size,
		},
		Destination: collector.Destination{
			Kind:          "external",
			AccountDomain: domain,
			Recipients:    policy.NormaliseRecipientDomains(req.Recipients),
		},
		Justification: clip(strings.TrimSpace(req.Justification), 2000),
		Inline:        []byte(text.String()),
	}, nil
}

// attachmentText is what the detectors read of one attachment: a document's
// or archive's text, a text file as it is, and nothing for anything else (an
// image is not read here; there is no OCR on the server).
func attachmentText(raw []byte, limit int) string {
	if limit <= 0 {
		return ""
	}
	if x, ok := extract.Text(raw, limit); ok {
		return x.Text
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	return ""
}

// answer turns the endpoint's decision into what the add-in does.
func answer(r decision.Result, justified bool) Response {
	out := Response{
		Verdict:    VerdictAllow,
		Allow:      true,
		PolicyName: r.Explain.PolicyName,
		DataTypes:  r.Explain.DataTypes,
		Instead:    r.Explain.Instead,
	}
	switch {
	case r.Verdict.Blocks() || r.Verdict.RequiresApproval():
		// Approval has no queue an add-in can wait on; a rule that asks for
		// one stops the message, as the browser does while it waits.
		out.Verdict, out.Allow = VerdictBlock, false
		out.Message = messageOr(r.Message,
			"This message contains data your organisation does not permit to these recipients.")
	case r.Verdict.RequiresJustification() && !justified:
		out.Verdict, out.Allow = VerdictJustify, false
		out.Reasons = r.Reasons
		out.Message = messageOr(r.Message,
			"Your organisation requires a business reason before this message is sent.")
	case r.Verdict == policy.Warn:
		out.Verdict = VerdictWarn
		out.Message = messageOr(r.Message,
			"This message contains sensitive data. Your organisation permits it and has recorded it.")
	}
	return out
}

// worthRecording keeps the record to policy events: a policy matched (or an
// exception waived one), or the message carries confidential or restricted
// data.
func worthRecording(r decision.Result) bool {
	if r.Event.Verdict.PolicyID != "" {
		return true
	}
	switch r.Event.Classification.Label {
	case "HIGHLY_RESTRICTED", "RESTRICTED", "CONFIDENTIAL":
		return true
	}
	return false
}

// ringsFor is the add-in's own device ring, the one its events are recorded
// against and the one the stand-in device is enrolled in. A resolver that is
// not configured -- or that has lost the device -- serves the
// general-population bundle: every rollout that completed, so the add-in never
// enforces more than the whole fleet does, and a transient error never blocks
// a send because it widened the add-in past where the endpoints actually are.
func (s *Service) ringsFor(ctx context.Context, who store.MailAddinPrincipal) (int16, error) {
	if s.rings == nil {
		return store.MaxRing, nil
	}
	ring, err := s.rings.DeviceRing(ctx, who.TenantID, who.DeviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.MaxRing, nil
	}
	if err != nil {
		return 0, fmt.Errorf("mailcheck: device ring: %w", err)
	}
	return ring, nil
}

// loopFor returns the decision loop over the tenant's rollout-gated bundle for
// the add-in device's ring, built when the version changes. A tenant with no
// published bundle gets a loop with none, which logs and allows -- the
// endpoint's own stance.
func (s *Service) loopFor(ctx context.Context, who store.MailAddinPrincipal) (*decision.Loop, error) {
	var b *policy.Bundle
	var version int64
	ring, err := s.ringsFor(ctx, who)
	if err != nil {
		return nil, err
	}
	signed, err := s.bundles.LatestForRing(ctx, who.TenantID, nil, ring)
	switch {
	case errors.Is(err, bundle.ErrNoBundle):
	case err != nil:
		return nil, fmt.Errorf("mailcheck: bundle: %w", err)
	default:
		version = signed.Version
	}

	s.mu.Lock()
	cur, ok := s.loops[who.TenantID]
	s.mu.Unlock()
	if ok && cur.version == version {
		return cur.loop, nil
	}

	if version > 0 {
		// The payload is what was signed and stored by this server; it is
		// decoded, not verified again.
		b = &policy.Bundle{}
		if err := json.Unmarshal(signed.Payload, b); err != nil {
			return nil, fmt.Errorf("mailcheck: decode bundle %d: %w", version, err)
		}
	}
	loop := decision.New(static{b}, decision.Options{
		MaxInspectBytes: MaxInspectBytes,
		Enforce:         true,
		AgentVersion:    AgentVersion,
		DeviceID:        who.DeviceID.String(),
		Now:             func() time.Time { return s.now().UTC() },
	})
	s.mu.Lock()
	s.loops[who.TenantID] = tenantLoop{version: version, loop: loop}
	s.mu.Unlock()
	return loop, nil
}

type static struct{ b *policy.Bundle }

func (s static) Bundle() *policy.Bundle { return s.b }

func (s *Service) acquire(tenant uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[tenant] >= MaxConcurrentPerTenant {
		return false
	}
	s.busy[tenant]++
	return true
}

func (s *Service) release(tenant uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[tenant]--; s.busy[tenant] <= 0 {
		delete(s.busy, tenant)
	}
}

func messageOr(authored, fallback string) string {
	if strings.TrimSpace(authored) != "" {
		return authored
	}
	return fallback
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
