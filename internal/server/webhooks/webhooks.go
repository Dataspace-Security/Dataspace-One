// Package webhooks delivers signed notices about things that happened in the
// product to https endpoints a tenant subscribed.
//
// # What a notice is
//
// One JSON body per thing that happened: an incident opened, an approval
// waiting, a rollout halted. Not the event stream -- that is the SIEM
// forwarder's job, and a receiver that wanted every file read would be a
// collector, not a webhook. Each body carries ids, which device, which
// channel, the risk band, who, and a link back into the console. It never
// carries a file name, a matched value, or evidence, for the same reason the
// SIEM forwarder's CEF mapping does not: a Slack channel is not a place
// where a per-user evidence grant can be enforced.
//
// # How a notice is delivered
//
// Enqueued as a row, then POSTed by a worker that polls for due rows across
// every tenant. A failure schedules a retry on a fixed backoff -- five
// attempts over about four hours -- and then parks the row where the
// console's Retry button can pick it up. Each delivery is signed with an
// HMAC the receiver verifies, the same scheme as the SIEM webhook sink, and
// the destination address is guarded the same way (siem.Reach): a tenant's
// URL is input to our network, and 169.254.169.254 is not a webhook receiver.
package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The events an endpoint can subscribe to. A closed vocabulary: the console
// offers exactly these as chips, and the API refuses anything else.
const (
	EventIncidentCreated     = "incident.created"
	EventIncidentResolved    = "incident.resolved"
	EventApprovalRequested   = "approval.requested"
	EventApprovalDecided     = "approval.decided"
	EventDeviceOffline       = "device.offline"
	EventRolloutHalted       = "rollout.halted"
	EventEnforcementDisabled = "enforcement.disabled"

	// Two-person change approval and break-glass elevation (FEAT-004).
	EventChangeApprovalRequested = "change_approval.requested"
	EventChangeApprovalDecided   = "change_approval.decided"
	EventBreakglassActivated     = "breakglass.activated"
	EventBreakglassEnded         = "breakglass.ended"

	// EventTest is what "Send test" delivers. Not subscribable: it goes to
	// the endpoint the button was pressed on, whatever its subscriptions.
	EventTest = "test"
)

// Events is every subscribable event, in the order the console shows them.
var Events = []string{
	EventIncidentCreated, EventIncidentResolved,
	EventApprovalRequested, EventApprovalDecided,
	EventDeviceOffline, EventRolloutHalted, EventEnforcementDisabled,
	EventChangeApprovalRequested, EventChangeApprovalDecided,
	EventBreakglassActivated, EventBreakglassEnded,
}

// Known reports whether an event name may be subscribed to.
func Known(event string) bool {
	for _, e := range Events {
		if e == event {
			return true
		}
	}
	return false
}

// Delivery policy.
const (
	// MaxAttempts is how many tries a notice gets before it is parked.
	MaxAttempts = 5
	// FailingAfter is how many consecutive failures flag an endpoint.
	FailingAfter = 3
	// PollInterval is how often the worker looks for due deliveries. Emit
	// also wakes it, so a fresh notice does not wait this long.
	PollInterval = 15 * time.Second
	// claimLease is how long a claimed delivery is held before another
	// replica may take it: longer than one attempt can possibly take.
	claimLease = 2 * time.Minute
	// PreviousSecretGrace is how long a rotated-out secret keeps signing.
	PreviousSecretGrace = 24 * time.Hour

	dialTimeout    = 5 * time.Second
	attemptTimeout = 15 * time.Second
	batchSize      = 50
	concurrency    = 8
)

// backoff is the wait after the nth failure (index n-1). Four waits between
// five attempts, summing to four hours: a receiver that is down for a
// deploy gets the notice when it comes back, and one that is gone for the
// afternoon still gets it before the evening.
var backoff = [MaxAttempts - 1]time.Duration{
	5 * time.Minute, 20 * time.Minute, 60 * time.Minute, 155 * time.Minute,
}

// Service enqueues and delivers notices. A nil *Service is a valid no-op:
// every emission point calls Emit unconditionally, and a deployment without
// a sealer (which cannot open a signing secret) simply has none.
type Service struct {
	db      *store.DB
	sealer  pki.Sealer
	reach   siem.Reach
	baseURL string
	now     func() time.Time
	client  *http.Client
	log     *slog.Logger

	// wake is poked by Emit so the worker sends a new notice at once rather
	// than on its next poll. Buffered one deep: a hundred emits during a
	// pass collapse into one extra pass.
	wake chan struct{}

	// people shows a notice's user under the tenant's pseudonym setting.
	people *people.Resolver
}

// New builds a service. baseURL is the console's public address, used for
// the link in every notice; empty means the link is omitted.
func New(db *store.DB, sealer pki.Sealer, reach siem.Reach, baseURL string, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{
		db: db, sealer: sealer, reach: reach,
		baseURL: strings.TrimRight(baseURL, "/"),
		now:     now,
		client: &http.Client{
			Timeout: attemptTimeout,
			Transport: &http.Transport{
				DialContext:         reach.DialContext(dialTimeout),
				TLSHandshakeTimeout: dialTimeout,
				MaxIdleConnsPerHost: 2,
			},
			// A redirect is a second destination the guard did not check at
			// creation time. The dialer's control hook would still refuse a
			// private one, but a notice bounced to a different public host is
			// not a delivery either. The receiver gets the 3xx recorded.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		log:    slog.Default(),
		people: people.NewResolver(db, sealer),
		wake:   make(chan struct{}, 1),
	}
}

// Link builds a console URL for a notice, or "" when no base URL is set.
func (s *Service) Link(path string) string {
	if s == nil || s.baseURL == "" {
		return ""
	}
	return s.baseURL + path
}

// NewSecret mints a signing secret: 256 bits, prefixed so that one found in
// a log or a config file is recognisable for what it is.
func NewSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "whsec_" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ValidateURL refuses an endpoint URL the worker would never deliver to,
// while the administrator is still looking at the form.
//
// https only, except on the customer-hosted edition (ReachPrivate), where a
// receiver on the same network over plain http is the same allowance the
// SIEM webhook sink already makes. The host is resolved here as well as
// checked at dial time: the dial-time check is the one that cannot be
// raced, but "that name resolves to 10.0.0.4" is a better error now than a
// parked delivery with "refused" in it later.
func (s *Service) ValidateURL(ctx context.Context, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("url is not a valid URL")
	}
	if u.User != nil {
		return errors.New("url must not carry credentials")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if s == nil || s.reach != siem.ReachPrivate {
			return errors.New("url must be https")
		}
	default:
		return errors.New("url must be https")
	}

	reach := siem.ReachPublic
	if s != nil {
		reach = s.reach
	}
	host := strings.Trim(u.Hostname(), "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := reach.Blocked(ip); err != nil {
			return fmt.Errorf("url points at a private or internal address: %w", err)
		}
		return nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("url host %q does not resolve", host)
	}
	for _, ip := range addrs {
		if err := reach.Blocked(ip); err != nil {
			return fmt.Errorf("url host %q resolves to a private or internal address: %w", host, err)
		}
	}
	return nil
}

// Emit enqueues a notice for every endpoint subscribed to `event`, with a
// skipped row for each paused one, and wakes the worker.
//
// Best-effort and quick, because it runs inside request handlers and the
// ingest path: a failure to enqueue is logged, never returned, since the
// incident was still opened and the approval still filed. `data` is the
// caller's responsibility to keep to ids, names and links -- see the package
// comment.
func (s *Service) Emit(ctx context.Context, tenantID uuid.UUID, event string, data map[string]any) {
	if s == nil || s.db == nil {
		return
	}
	// Detached from the request: a handler returning (and cancelling its
	// context) must not lose the row.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	endpoints, err := s.db.SubscribedWebhookEndpoints(ctx, tenantID, event)
	if err != nil {
		s.log.Warn("webhooks: list endpoints", "event", event, "err", err)
		return
	}
	if len(endpoints) == 0 {
		return
	}

	// A notice names its user the way the tenant's lists do: a pseudonym
	// while "Show pseudonyms until a case is opened" is on (people.View),
	// nothing at all if the setting cannot be read. Done here, once, so no
	// emission point can forget it.
	view, err := s.people.ForTenant(ctx, tenantID)
	if err != nil {
		view = people.Opaque()
	}
	data = view.Payload(data)

	now := s.now().UTC()
	var rows []store.WebhookDelivery
	for _, e := range endpoints {
		d, err := s.newDelivery(tenantID, e, event, data, now)
		if err != nil {
			s.log.Warn("webhooks: build notice", "event", event, "err", err)
			return
		}
		if !e.Enabled {
			d.NextAttemptAt = nil
			d.Error = "skipped: endpoint paused"
		}
		rows = append(rows, d)
	}
	if err := s.db.InsertWebhookDeliveries(ctx, tenantID, rows); err != nil {
		s.log.Warn("webhooks: enqueue", "event", event, "err", err)
		return
	}
	s.poke()
}

// EnqueueTest files a test notice for one endpoint, subscriptions and pause
// state notwithstanding, and returns its id for Attempt.
func (s *Service) EnqueueTest(ctx context.Context, tenantID, endpointID uuid.UUID) (uuid.UUID, error) {
	if s == nil || s.db == nil {
		return uuid.Nil, errors.New("webhooks: not configured")
	}
	e, err := s.db.GetWebhookEndpoint(ctx, tenantID, endpointID)
	if err != nil {
		return uuid.Nil, err
	}
	d, err := s.newDelivery(tenantID, e, EventTest, map[string]any{
		"message": "This is a test delivery from DSS ONE. It carries no data.",
	}, s.now().UTC())
	if err != nil {
		return uuid.Nil, err
	}
	if err := s.db.InsertWebhookDeliveries(ctx, tenantID, []store.WebhookDelivery{d}); err != nil {
		return uuid.Nil, err
	}
	return d.ID, nil
}

// EventPlaybookStep is what a playbook's "call a webhook" step delivers. Not
// subscribable: it goes to the one endpoint the step names.
const EventPlaybookStep = "playbook.step"

// EmitTo enqueues a notice for one named endpoint, whatever its
// subscriptions: a playbook step that calls a webhook. The notice goes
// through the same queue, signing, retry and pseudonym rule as Emit, and a
// paused endpoint gets a skipped row, as Emit gives it.
func (s *Service) EmitTo(ctx context.Context, tenantID, endpointID uuid.UUID, event string, data map[string]any) (uuid.UUID, error) {
	if s == nil || s.db == nil {
		return uuid.Nil, errors.New("webhooks: not configured")
	}
	e, err := s.db.GetWebhookEndpoint(ctx, tenantID, endpointID)
	if err != nil {
		return uuid.Nil, err
	}
	view, err := s.people.ForTenant(ctx, tenantID)
	if err != nil {
		view = people.Opaque()
	}
	d, err := s.newDelivery(tenantID, e, event, view.Payload(data), s.now().UTC())
	if err != nil {
		return uuid.Nil, err
	}
	if !e.Enabled {
		d.NextAttemptAt = nil
		d.Error = "skipped: endpoint paused"
	}
	if err := s.db.InsertWebhookDeliveries(ctx, tenantID, []store.WebhookDelivery{d}); err != nil {
		return uuid.Nil, err
	}
	s.poke()
	return d.ID, nil
}

func (s *Service) newDelivery(tenantID uuid.UUID, e store.WebhookEndpoint, event string, data map[string]any, now time.Time) (store.WebhookDelivery, error) {

	id := store.NewID()
	if data == nil {
		data = map[string]any{}
	}
	body, err := json.Marshal(map[string]any{
		"id":         id.String(),
		"event":      event,
		"created_at": now.Format(time.RFC3339),
		"tenant_id":  tenantID.String(),
		"data":       data,
	})
	if err != nil {
		return store.WebhookDelivery{}, err
	}
	at := now
	return store.WebhookDelivery{
		ID: id, TenantID: tenantID, EndpointID: e.ID, Event: event,
		Payload: body, NextAttemptAt: &at,
	}, nil
}

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Outcome is what one attempt produced.
type Outcome struct {
	// OK is a 2xx from the receiver.
	OK bool
	// Status is the receiver's HTTP status, 0 when the connection failed.
	Status int
	// Error explains a failure in the receiver's or the dialer's words.
	Error string
	// Parked is true when this was the last attempt the schedule allows.
	Parked   bool
	Duration time.Duration
}

// Attempt delivers one specific undelivered notice now, for Send test and
// Retry now. It claims the row the same way the worker does, so a worker
// pass in the same moment does not send it twice.
func (s *Service) Attempt(ctx context.Context, tenantID, deliveryID uuid.UUID) (Outcome, error) {
	if s == nil || s.db == nil {
		return Outcome{}, errors.New("webhooks: not configured")
	}
	job, err := s.db.ClaimWebhookDelivery(ctx, tenantID, deliveryID, s.now(), claimLease)
	if err != nil {
		return Outcome{}, err
	}
	return s.deliver(ctx, job, true)
}

// Run polls for due deliveries until ctx ends. Safe on every replica: a
// claim is a locked UPDATE, so two workers split the due rows between them.
func (s *Service) Run(ctx context.Context, log *slog.Logger) {
	if s == nil {
		return
	}
	if log != nil {
		s.log = log
	}
	ticker := time.NewTicker(PollInterval)
	defer ticker.Stop()
	for {
		for s.DeliverDue(ctx) == batchSize {
			// A full batch means there is probably more; drain before sleeping.
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		}
	}
}

// DeliverDue runs one pass: claim what is due, send it, record it. Returns
// how many deliveries it claimed.
func (s *Service) DeliverDue(ctx context.Context) int {
	if s == nil || s.db == nil {
		return 0
	}
	jobs, err := s.db.ClaimDueWebhookDeliveries(ctx, s.now(), claimLease, batchSize)
	if err != nil {
		s.log.Warn("webhooks: claim due deliveries", "err", err)
		return 0
	}
	if len(jobs) == 0 {
		return 0
	}

	// Bounded fan-out. One receiver that holds the connection open for the
	// whole attempt timeout must not hold every other tenant's notices
	// behind it, and an unbounded fan-out would open a socket per row.
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for _, job := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(job store.WebhookJob) {
			defer wg.Done()
			defer func() { <-sem }()
			if _, err := s.deliver(ctx, job, false); err != nil {
				s.log.Warn("webhooks: deliver", "delivery", job.Delivery.ID, "err", err)
			}
		}(job)
	}
	wg.Wait()
	return len(jobs)
}

// deliver makes one attempt at a claimed job and records the result.
//
// forced is the console's explicit Send test or Retry now, which goes to a
// paused endpoint too; the worker skips a paused endpoint instead, so a
// pause stops the flow rather than merely delaying it.
func (s *Service) deliver(ctx context.Context, job store.WebhookJob, forced bool) (Outcome, error) {
	d, e := job.Delivery, job.Endpoint
	if !e.Enabled && !forced {
		return Outcome{Error: "skipped: endpoint paused"},
			s.db.SkipWebhookDelivery(ctx, d.TenantID, d.ID, "skipped: endpoint paused")
	}

	attempt := d.Attempt + 1
	out := s.post(ctx, d, e)
	now := s.now().UTC()

	rec := store.WebhookAttempt{
		DeliveryID: d.ID, EndpointID: e.ID, Attempt: attempt,
		Error: out.Error, DurationMS: int(out.Duration / time.Millisecond),
		FailingAfter: FailingAfter,
	}
	if out.Status > 0 {
		status := out.Status
		rec.Status = &status
	}
	switch {
	case out.OK:
		rec.DeliveredAt = &now
	case attempt >= MaxAttempts:
		out.Parked = true
	default:
		next := now.Add(backoff[attempt-1])
		rec.NextAttemptAt = &next
	}
	if err := s.db.RecordWebhookAttempt(ctx, d.TenantID, rec); err != nil {
		return out, fmt.Errorf("record attempt: %w", err)
	}
	return out, nil
}

// post signs and sends one body, and reads the answer. It never returns an
// error: every failure is an Outcome, because every failure is recorded.
func (s *Service) post(ctx context.Context, d store.WebhookDelivery, e store.WebhookEndpoint) Outcome {
	if s.sealer == nil {
		// Fail closed, the same as ticketing: a notice the receiver cannot
		// verify is worse than none, since the receiver may act on it.
		return Outcome{Error: "no key encryption key is configured; cannot sign"}
	}
	secret, err := s.sealer.Open(ctx, e.SecretSealed)
	if err != nil {
		return Outcome{Error: "could not open the signing secret"}
	}
	var previous []byte
	if len(e.PreviousSecretSealed) > 0 && e.PreviousValidUntil != nil && e.PreviousValidUntil.After(s.now()) {
		previous, _ = s.sealer.Open(ctx, e.PreviousSecretSealed)
	}

	// The stored payload is sent byte-for-byte as read back, and the
	// signature covers exactly those bytes plus the timestamp, so a receiver
	// verifies what it got rather than what it re-serialised.
	body := []byte(d.Payload)
	ts := strconv.FormatInt(s.now().Unix(), 10)

	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL, bytes.NewReader(body))
	if err != nil {
		return Outcome{Error: "invalid url: " + err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", siem.Vendor+"-"+siem.Product)
	req.Header.Set("X-Dataspace-Event", d.Event)
	req.Header.Set("X-Dataspace-Delivery", d.ID.String())
	req.Header.Set("X-Dataspace-Timestamp", ts)
	req.Header.Set("X-Dataspace-Signature", Sign(secret, ts, body))
	if len(previous) > 0 {
		req.Header.Set("X-Dataspace-Signature-Previous", Sign(previous, ts, body))
	}

	started := s.now()
	resp, err := s.client.Do(req)
	took := s.now().Sub(started)
	if err != nil {
		return Outcome{Error: clipError(err), Duration: took}
	}
	defer resp.Body.Close()
	// Drained and capped, as the SIEM sink does: a receiver answering with a
	// gigabyte must not make the worker read it.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	out := Outcome{Status: resp.StatusCode, Duration: took}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		out.OK = true
	} else {
		out.Error = "receiver returned " + resp.Status
	}
	return out
}

// Sign computes the delivery signature: hex HMAC-SHA256 over
// "<timestamp>.<body>", presented as "sha256=<hex>". Exported so a test --
// or a receiver written in Go -- verifies with the same function.
func Sign(secret []byte, ts string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// MaxSignatureAge is how far a delivery timestamp may be from the receiver's
// clock. Older than this, or further in the future, is refused.
const MaxSignatureAge = 5 * time.Minute

// ErrSignature is every reason a delivery does not verify. A bad timestamp
// and a bad signature are the same answer.
var ErrSignature = errors.New("webhooks: signature does not verify")

// seenDeliveries rejects a replay of the same timestamp and signature while
// that timestamp is still acceptable. Process-local: two replicas can each
// accept one copy; a receiver behind several replicas needs a shared store.
var seenDeliveries sync.Map

// rememberDelivery keeps key until the delivery's own timestamp leaves the
// acceptance window. Keeping it from "now" let a timestamp set up to
// MaxSignatureAge in the future be replayed once the entry expired (N12).
func rememberDelivery(key string, sent, now time.Time) bool {
	seenDeliveries.Range(func(k, v any) bool {
		if until, ok := v.(time.Time); ok && now.After(until) {
			seenDeliveries.Delete(k)
		}
		return true
	})
	_, loaded := seenDeliveries.LoadOrStore(key, sent.Add(MaxSignatureAge))
	return !loaded
}

// Verify checks one secret against the signature header. During a rotation
// the receiver calls it again with the previous secret. The body must be the
// raw bytes that arrived, not a re-encoded JSON value. An empty secret is
// refused. The same timestamp and signature are refused a second time inside
// the acceptance window (N12).
func Verify(secret []byte, ts string, body []byte, signature string, now time.Time) error {
	if len(secret) == 0 || strings.TrimSpace(string(secret)) == "" {
		return ErrSignature
	}
	sent, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrSignature
	}
	when := time.Unix(sent, 0)
	if when.After(now.Add(MaxSignatureAge)) || now.Sub(when) > MaxSignatureAge {
		return ErrSignature
	}
	want := Sign(secret, ts, body)
	if subtle.ConstantTimeCompare([]byte(signature), []byte(want)) != 1 {
		return ErrSignature
	}
	if !rememberDelivery(ts+"\n"+signature, when, now) {
		return ErrSignature
	}
	return nil
}

// clipError keeps a dial error readable: the url.Error wrapper repeats the
// URL, which the row already names.
func clipError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	return msg
}

// IsNotFound reports whether a store error means the row does not exist.
func IsNotFound(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
