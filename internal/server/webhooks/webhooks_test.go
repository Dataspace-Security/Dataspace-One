package webhooks_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// --- URL guard: no database -------------------------------------------------

func TestValidateURLRefusesWhatTheWorkerWouldNeverReach(t *testing.T) {
	public := webhooks.New(nil, nil, siem.ReachPublic, "", nil)
	private := webhooks.New(nil, nil, siem.ReachPrivate, "", nil)
	ctx := context.Background()

	cases := []struct {
		name string
		svc  *webhooks.Service
		url  string
		want string // substring of the error, "" for accepted
	}{
		{"public https to a routable address", public, "https://8.8.8.8/hooks/dlp", ""},
		{"plain http on the multi-tenant service", public, "http://8.8.8.8/hooks", "must be https"},
		{"not a url", public, "hooks.example.com", "not a valid URL"},
		{"credentials in the url", public, "https://user:pw@8.8.8.8/x", "credentials"},
		{"rfc1918", public, "https://10.0.0.4/hook", "private or internal"},
		{"loopback", public, "https://127.0.0.1/hook", "private or internal"},
		{"the metadata service", public, "https://169.254.169.254/latest", "private or internal"},
		{"a name that resolves to loopback", public, "https://localhost/hook", "resolves to a private"},
		{"customer-hosted edition may use http on its own network", private, "http://127.0.0.1:9/hook", ""},
		{"the metadata service is refused everywhere", private, "https://169.254.169.254/", "private or internal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.svc.ValidateURL(ctx, tc.url)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused %s: %v", tc.url, err)
			case tc.want != "" && err == nil:
				t.Fatalf("accepted %s, want an error mentioning %q", tc.url, tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("error for %s = %q, want it to mention %q", tc.url, err, tc.want)
			}
		})
	}
}

// --- Delivery: database plus a loopback receiver ----------------------------

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type captured struct {
	header http.Header
	body   []byte
}

// receiver records every request and answers with the status it is told to.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	got    []captured
}

func newReceiver(t *testing.T, status int) *receiver {
	t.Helper()
	r := &receiver{status: status}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.got = append(r.got, captured{header: req.Header.Clone(), body: body})
		status := r.status
		r.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) requests() []captured {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]captured(nil), r.got...)
}

type env struct {
	db     *store.DB
	tenant store.Tenant
	sealer pki.Sealer
	clock  *fakeClock
	svc    *webhooks.Service
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st := storetest.Start(t)
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Now().UTC().Truncate(time.Second)}
	return &env{
		db: st.DB, tenant: st.NewTenant(t, "alpha-bank"), sealer: sealer, clock: clock,
		// ReachPrivate so the loopback httptest receiver is allowed.
		svc: webhooks.New(st.DB, sealer, siem.ReachPrivate, "https://console.example", clock.Now),
	}
}

// endpoint stores one, returning it and the plaintext secret.
func (e *env) endpoint(t *testing.T, url string, events ...string) (store.WebhookEndpoint, string) {
	t.Helper()
	secret, err := webhooks.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := e.sealer.Seal(context.Background(), []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := e.db.CreateWebhookEndpoint(context.Background(), store.WebhookEndpoint{
		TenantID: e.tenant.ID, URL: url, SecretSealed: sealed, Events: events,
	})
	if err != nil {
		t.Fatalf("create endpoint: %v", err)
	}
	return ep, secret
}

func (e *env) deliveries(t *testing.T) []store.WebhookDelivery {
	t.Helper()
	ds, err := e.db.ListWebhookDeliveries(context.Background(), e.tenant.ID, 50)
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	return ds
}

func (e *env) endpointByID(t *testing.T, id uuid.UUID) store.WebhookEndpoint {
	t.Helper()
	ep, err := e.db.GetWebhookEndpoint(context.Background(), e.tenant.ID, id)
	if err != nil {
		t.Fatalf("get endpoint: %v", err)
	}
	return ep
}

func TestEmitDeliversASignedNoticeWithNothingSensitiveInIt(t *testing.T) {
	e := newEnv(t)
	rx := newReceiver(t, http.StatusOK)
	ep, secret := e.endpoint(t, rx.URL, webhooks.EventIncidentCreated)

	incidentID := uuid.NewString()
	e.svc.Emit(context.Background(), e.tenant.ID, webhooks.EventIncidentCreated, map[string]any{
		"incident_id": incidentID, "channel": "usb", "severity": "high", "risk_band": "critical",
		"link": e.svc.Link("/incidents"),
	})

	// Asserted through the receiver rather than DeliverDue's claim count:
	// the claim is deployment-wide, and other tests' rows may be due too.
	e.svc.DeliverDue(context.Background())
	got := rx.requests()
	if len(got) != 1 {
		t.Fatalf("receiver saw %d requests, want 1", len(got))
	}
	req := got[0]

	// Headers name the event and the delivery, and the signature verifies
	// with the receiver's copy of the secret over exactly the bytes sent.
	if h := req.header.Get("X-Dataspace-Event"); h != webhooks.EventIncidentCreated {
		t.Errorf("X-Dataspace-Event = %q", h)
	}
	ts := req.header.Get("X-Dataspace-Timestamp")
	if ts == "" {
		t.Fatal("no X-Dataspace-Timestamp header")
	}
	if want, got := webhooks.Sign([]byte(secret), ts, req.body), req.header.Get("X-Dataspace-Signature"); got != want {
		t.Errorf("signature = %q, want %q", got, want)
	}
	if req.header.Get("X-Dataspace-Signature-Previous") != "" {
		t.Error("a never-rotated endpoint sent a previous-secret signature")
	}

	var body struct {
		ID    string         `json:"id"`
		Event string         `json:"event"`
		Data  map[string]any `json:"data"`
	}
	if err := json.Unmarshal(req.body, &body); err != nil {
		t.Fatalf("body is not JSON: %v\n%s", err, req.body)
	}
	if body.Event != webhooks.EventIncidentCreated || body.Data["incident_id"] != incidentID {
		t.Errorf("body = %s", req.body)
	}
	if body.Data["link"] != "https://console.example/incidents" {
		t.Errorf("link = %v", body.Data["link"])
	}
	if req.header.Get("X-Dataspace-Delivery") != body.ID {
		t.Errorf("X-Dataspace-Delivery %q does not match body id %q", req.header.Get("X-Dataspace-Delivery"), body.ID)
	}
	for _, forbidden := range []string{"object_path", "matches", "evidence"} {
		if _, present := body.Data[forbidden]; present {
			t.Errorf("notice carries %q", forbidden)
		}
	}

	// The row and the endpoint both say so.
	ds := e.deliveries(t)
	if len(ds) != 1 || ds[0].DeliveredAt == nil || ds[0].Status == nil || *ds[0].Status != 200 || ds[0].Attempt != 1 {
		t.Fatalf("delivery row = %+v", ds)
	}
	if ds[0].ID.String() != body.ID {
		t.Errorf("row id %s, body id %s", ds[0].ID, body.ID)
	}
	after := e.endpointByID(t, ep.ID)
	if after.LastStatus == nil || *after.LastStatus != 200 || after.Failing || after.LastDeliveryAt == nil {
		t.Errorf("endpoint after delivery = %+v", after)
	}

	// Nothing left to do.
	e.svc.DeliverDue(context.Background())
	if got := len(rx.requests()); got != 1 {
		t.Errorf("second pass sent again: receiver saw %d requests", got)
	}
}

func TestEmitOnlyReachesEndpointsSubscribedToTheEvent(t *testing.T) {
	e := newEnv(t)
	rx := newReceiver(t, http.StatusOK)
	e.endpoint(t, rx.URL, webhooks.EventRolloutHalted)

	e.svc.Emit(context.Background(), e.tenant.ID, webhooks.EventIncidentCreated, map[string]any{"incident_id": "x"})
	if ds := e.deliveries(t); len(ds) != 0 {
		t.Fatalf("an unsubscribed endpoint got %d deliveries", len(ds))
	}
}

func TestFailuresBackOffFiveTimesOverFourHoursThenPark(t *testing.T) {
	e := newEnv(t)
	rx := newReceiver(t, http.StatusServiceUnavailable)
	ep, _ := e.endpoint(t, rx.URL, webhooks.EventRolloutHalted)
	ctx := context.Background()

	e.svc.Emit(ctx, e.tenant.ID, webhooks.EventRolloutHalted, map[string]any{"rollout_id": "r1"})

	// 5, 20, 60 and 155 minutes: four waits, four hours.
	waits := []time.Duration{5 * time.Minute, 20 * time.Minute, 60 * time.Minute, 155 * time.Minute}
	start := e.clock.Now()

	for attempt := 1; attempt <= webhooks.MaxAttempts; attempt++ {
		e.svc.DeliverDue(ctx)
		if got := len(rx.requests()); got != attempt {
			t.Fatalf("attempt %d: receiver saw %d requests", attempt, got)
		}
		d := e.deliveries(t)[0]
		if d.Attempt != attempt || d.Status == nil || *d.Status != 503 || d.DeliveredAt != nil {
			t.Fatalf("after attempt %d: row = %+v", attempt, d)
		}
		if !strings.Contains(d.Error, "503") {
			t.Errorf("after attempt %d: error = %q, want the status in it", attempt, d.Error)
		}

		after := e.endpointByID(t, ep.ID)
		if wantFailing := attempt >= webhooks.FailingAfter; after.Failing != wantFailing {
			t.Errorf("after attempt %d: failing = %v, want %v", attempt, after.Failing, wantFailing)
		}

		if attempt == webhooks.MaxAttempts {
			if d.NextAttemptAt != nil {
				t.Fatalf("after the last attempt the delivery is still scheduled for %v", d.NextAttemptAt)
			}
			break
		}
		if d.NextAttemptAt == nil {
			t.Fatalf("after attempt %d: parked early", attempt)
		}
		if want := e.clock.Now().Add(waits[attempt-1]); !d.NextAttemptAt.Equal(want) {
			t.Errorf("after attempt %d: next attempt at %v, want %v", attempt, d.NextAttemptAt, want)
		}

		// Not yet due.
		e.clock.Advance(waits[attempt-1] - time.Second)
		e.svc.DeliverDue(ctx)
		if got := len(rx.requests()); got != attempt {
			t.Fatalf("after attempt %d: sent again before the backoff elapsed", attempt)
		}
		e.clock.Advance(time.Second)
	}

	if total := e.clock.Now().Sub(start); total != 4*time.Hour {
		t.Errorf("the schedule spanned %v, want 4h", total)
	}
	if got := len(rx.requests()); got != webhooks.MaxAttempts {
		t.Errorf("receiver saw %d requests, want %d", got, webhooks.MaxAttempts)
	}
	// Parked means parked: the worker leaves it alone.
	e.clock.Advance(24 * time.Hour)
	e.svc.DeliverDue(ctx)
	if got := len(rx.requests()); got != webhooks.MaxAttempts {
		t.Errorf("a parked delivery was sent again")
	}

	// Retry now from the console gives it one more go, and a receiver that
	// has recovered clears the endpoint's flag.
	rx.mu.Lock()
	rx.status = http.StatusOK
	rx.mu.Unlock()
	d := e.deliveries(t)[0]
	out, err := e.svc.Attempt(ctx, e.tenant.ID, d.ID)
	if err != nil || !out.OK || out.Status != 200 {
		t.Fatalf("retry: out = %+v, err = %v", out, err)
	}
	if after := e.endpointByID(t, ep.ID); after.Failing {
		t.Error("endpoint still failing after a successful delivery")
	}
}

func TestAConnectionFailureIsRecordedWithoutAStatus(t *testing.T) {
	e := newEnv(t)
	rx := newReceiver(t, http.StatusOK)
	url := rx.URL
	rx.Close() // nothing is listening any more
	e.endpoint(t, url, webhooks.EventDeviceOffline)

	e.svc.Emit(context.Background(), e.tenant.ID, webhooks.EventDeviceOffline, map[string]any{"device_id": "d"})
	e.svc.DeliverDue(context.Background())

	d := e.deliveries(t)[0]
	if d.Status != nil || d.Attempt != 1 || d.Error == "" || d.NextAttemptAt == nil {
		t.Fatalf("row = %+v", d)
	}
}

func TestAPausedEndpointGetsASkippedRowUntilForced(t *testing.T) {
	e := newEnv(t)
	rx := newReceiver(t, http.StatusOK)
	ep, _ := e.endpoint(t, rx.URL, webhooks.EventApprovalRequested)
	ctx := context.Background()
	if err := e.db.SetWebhookEndpointEnabled(ctx, e.tenant.ID, ep.ID, false); err != nil {
		t.Fatal(err)
	}

	e.svc.Emit(ctx, e.tenant.ID, webhooks.EventApprovalRequested, map[string]any{"approval_id": "a"})
	ds := e.deliveries(t)
	if len(ds) != 1 || ds[0].NextAttemptAt != nil || ds[0].Attempt != 0 || !strings.Contains(ds[0].Error, "paused") {
		t.Fatalf("paused endpoint: rows = %+v", ds)
	}
	e.svc.DeliverDue(ctx)
	if len(rx.requests()) != 0 {
		t.Fatalf("the worker sent to a paused endpoint")
	}

	// Send test / Retry now is explicit and goes through.
	out, err := e.svc.Attempt(ctx, e.tenant.ID, ds[0].ID)
	if err != nil || !out.OK {
		t.Fatalf("forced attempt: out = %+v, err = %v", out, err)
	}
	if len(rx.requests()) != 1 {
		t.Fatal("forced attempt did not reach the receiver")
	}
}

func TestAfterRotationBothSecretsSignUntilTheGraceEnds(t *testing.T) {
	e := newEnv(t)
	rx := newReceiver(t, http.StatusOK)
	ep, oldSecret := e.endpoint(t, rx.URL, webhooks.EventEnforcementDisabled)
	ctx := context.Background()

	newSecret, _ := webhooks.NewSecret()
	sealed, _ := e.sealer.Seal(ctx, []byte(newSecret))
	until := e.clock.Now().Add(webhooks.PreviousSecretGrace)
	if err := e.db.RotateWebhookSecret(ctx, e.tenant.ID, ep.ID, sealed, until); err != nil {
		t.Fatal(err)
	}

	e.svc.Emit(ctx, e.tenant.ID, webhooks.EventEnforcementDisabled, map[string]any{"reason": "drill"})
	e.svc.DeliverDue(ctx)
	req := rx.requests()[0]
	ts := req.header.Get("X-Dataspace-Timestamp")
	if got, want := req.header.Get("X-Dataspace-Signature"), webhooks.Sign([]byte(newSecret), ts, req.body); got != want {
		t.Errorf("current signature = %q, want %q", got, want)
	}
	if got, want := req.header.Get("X-Dataspace-Signature-Previous"), webhooks.Sign([]byte(oldSecret), ts, req.body); got != want {
		t.Errorf("previous signature = %q, want %q", got, want)
	}

	// Past the window the old secret is gone from the wire.
	e.clock.Advance(webhooks.PreviousSecretGrace + time.Minute)
	e.svc.Emit(ctx, e.tenant.ID, webhooks.EventEnforcementDisabled, map[string]any{"reason": "drill 2"})
	e.svc.DeliverDue(ctx)
	if got := rx.requests(); len(got) != 2 || got[1].header.Get("X-Dataspace-Signature-Previous") != "" {
		t.Errorf("previous-secret signature still sent after the grace window")
	}
}

func TestNoSealerFailsClosed(t *testing.T) {
	e := newEnv(t)
	rx := newReceiver(t, http.StatusOK)
	e.endpoint(t, rx.URL, webhooks.EventIncidentResolved)

	unsealed := webhooks.New(e.db, nil, siem.ReachPrivate, "", e.clock.Now)
	unsealed.Emit(context.Background(), e.tenant.ID, webhooks.EventIncidentResolved, map[string]any{"incident_id": "i"})
	unsealed.DeliverDue(context.Background())

	if len(rx.requests()) != 0 {
		t.Fatal("a notice went out unsigned")
	}
	d := e.deliveries(t)[0]
	if d.DeliveredAt != nil || !strings.Contains(d.Error, "key encryption key") {
		t.Fatalf("row = %+v", d)
	}
}

func TestANilServiceIsANoOp(t *testing.T) {
	var s *webhooks.Service
	s.Emit(context.Background(), uuid.New(), webhooks.EventIncidentCreated, nil)
	if s.Link("/x") != "" {
		t.Error("nil service produced a link")
	}
	if s.DeliverDue(context.Background()) != 0 {
		t.Error("nil service claimed work")
	}
	if err := s.ValidateURL(context.Background(), "https://8.8.8.8/x"); err != nil {
		t.Errorf("nil service refused a routable https url: %v", err)
	}
}
