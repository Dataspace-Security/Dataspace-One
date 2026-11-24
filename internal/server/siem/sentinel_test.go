package siem

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// fakeAzure is the two Microsoft endpoints a Sentinel destination talks to:
// Entra ID's token endpoint and a data collection endpoint. Each records
// what it was sent; ingest answers with the statuses queued in replies,
// then 204.
type fakeAzure struct {
	t   *testing.T
	srv *httptest.Server

	mu          sync.Mutex
	tokenCalls  int
	tokenForms  []map[string]string
	tokenStatus int
	ingests     []fakeIngest
	replies     []int
	tokenSeq    int
}

type fakeIngest struct {
	path  string
	query string
	auth  string
	rows  []map[string]any
}

const (
	testEntraTenant = "11111111-2222-3333-4444-555555555555"
	testClientID    = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	testDCR         = "dcr-0123456789abcdef0123456789abcdef"
)

func newFakeAzure(t *testing.T) *fakeAzure {
	t.Helper()
	f := &fakeAzure{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)

	old := EntraAuthority
	oldBackoff := sentinelBackoff
	EntraAuthority = f.srv.URL
	sentinelBackoff = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() {
		EntraAuthority = old
		sentinelBackoff = oldBackoff
	})
	// Tokens are cached per credential across sinks; each test starts clean.
	sentinelTokens = &tokenCache{m: map[string]cachedToken{}}
	return f
}

func (f *fakeAzure) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/"+testEntraTenant+"/oauth2/v2.0/token":
		_ = r.ParseForm()
		form := map[string]string{}
		for k := range r.PostForm {
			form[k] = r.PostForm.Get(k)
		}
		f.tokenCalls++
		f.tokenForms = append(f.tokenForms, form)
		if f.tokenStatus != 0 {
			w.WriteHeader(f.tokenStatus)
			_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}`)
			return
		}
		f.tokenSeq++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token_type": "Bearer", "expires_in": 3599,
			"access_token": fmt.Sprintf("tok-%d", f.tokenSeq),
		})
	case strings.HasPrefix(r.URL.Path, "/dataCollectionRules/"):
		body, _ := io.ReadAll(r.Body)
		var rows []map[string]any
		if err := json.Unmarshal(body, &rows); err != nil {
			f.t.Errorf("ingest body is not a JSON array: %v", err)
		}
		f.ingests = append(f.ingests, fakeIngest{
			path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization"), rows: rows,
		})
		if len(f.replies) > 0 {
			status := f.replies[0]
			f.replies = f.replies[1:]
			if status == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "0")
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"error":{"code":"Code`+fmt.Sprint(status)+`","message":"refused"}}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAzure) config() json.RawMessage {
	raw, _ := json.Marshal(SentinelConfig{TenantID: testEntraTenant, ClientID: testClientID, DCRImmutableID: testDCR})
	return raw
}

func (f *fakeAzure) sink(t *testing.T) *sentinelSink {
	t.Helper()
	s, err := NewSink(Destination{
		Name: "sentinel", Kind: KindSentinel, URL: f.srv.URL + "/", Secret: []byte("s3cret-value"),
		Reach: ReachPrivate, Config: f.config(),
	})
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*sentinelSink)
}

func sampleEvent(id string, risk int) store.Event {
	inc := uuid.New()
	return store.Event{
		ID: uuid.New(), EventID: id, DeviceID: uuid.New(), IncidentID: &inc,
		OccurredAt: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC), ReceivedAt: time.Now(),
		Channel: "usb", Operation: "copy", ActorUser: "User 7F3A2C", ObjectPath: `C:\Users\~\a.xlsx`,
		Verdict: "block", Enforced: true, RiskScore: risk,
		Matches: json.RawMessage(`{"aadhaar":{"count":12,"confidence":0.95}}`),
	}
}

func TestSentinelSendsEventsWithAClientCredentialToken(t *testing.T) {
	az := newFakeAzure(t)
	s := az.sink(t)

	if err := s.Send(context.Background(), "dlp.example", []store.Event{sampleEvent("e1", 80), sampleEvent("e2", 20)}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	// A second sink for the same credential reuses the cached token.
	if err := az.sink(t).Send(context.Background(), "dlp.example", []store.Event{sampleEvent("e3", 50)}); err != nil {
		t.Fatalf("second Send: %v", err)
	}

	az.mu.Lock()
	defer az.mu.Unlock()
	if az.tokenCalls != 1 {
		t.Errorf("token requested %d times, want 1 (cached)", az.tokenCalls)
	}
	form := az.tokenForms[0]
	if form["grant_type"] != "client_credentials" || form["client_id"] != testClientID ||
		form["client_secret"] != "s3cret-value" || form["scope"] != "https://monitor.azure.com//.default" {
		t.Errorf("token form = %v", form)
	}
	if len(az.ingests) != 2 {
		t.Fatalf("ingest calls = %d, want 2", len(az.ingests))
	}
	got := az.ingests[0]
	if got.path != "/dataCollectionRules/"+testDCR+"/streams/"+SentinelEventsStream {
		t.Errorf("path = %s", got.path)
	}
	if got.query != "api-version=2023-01-01" {
		t.Errorf("query = %s", got.query)
	}
	if got.auth != "Bearer tok-1" {
		t.Errorf("auth = %q", got.auth)
	}
	if len(got.rows) != 2 {
		t.Fatalf("rows = %d", len(got.rows))
	}
	row := got.rows[0]
	if row["EventId"] != "e1" || row["Channel"] != "usb" || row["Verdict"] != "block" ||
		row["TimeGenerated"] != "2026-11-01T10:00:00Z" || row["ActorUser"] != "User 7F3A2C" {
		t.Errorf("row = %v", row)
	}
	if det, _ := row["Detectors"].(map[string]any); det["aadhaar"] != float64(12) {
		t.Errorf("Detectors = %v", row["Detectors"])
	}
	// Nothing in a row is a matched value: no evidence field exists to carry one.
	for k := range row {
		if strings.Contains(strings.ToLower(k), "evidence") {
			t.Errorf("row carries %s", k)
		}
	}
}

func TestSentinelRetriesThrottlingAndServerErrors(t *testing.T) {
	az := newFakeAzure(t)
	az.replies = []int{http.StatusTooManyRequests, http.StatusServiceUnavailable}
	if err := az.sink(t).Send(context.Background(), "h", []store.Event{sampleEvent("e1", 80)}); err != nil {
		t.Fatalf("Send after two retryable failures: %v", err)
	}
	if n := len(az.ingests); n != 3 {
		t.Errorf("attempts = %d, want 3", n)
	}
}

func TestSentinelGivesUpAfterItsAttemptsAndSaysWhy(t *testing.T) {
	az := newFakeAzure(t)
	az.replies = []int{500, 500, 500, 500, 500}
	err := az.sink(t).Send(context.Background(), "h", []store.Event{sampleEvent("e1", 80)})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v, want the 500", err)
	}
	if n := len(az.ingests); n != sentinelAttempts {
		t.Errorf("attempts = %d, want %d", n, sentinelAttempts)
	}
}

func TestSentinelRefetchesARejectedToken(t *testing.T) {
	az := newFakeAzure(t)
	az.replies = []int{http.StatusUnauthorized}
	if err := az.sink(t).Send(context.Background(), "h", []store.Event{sampleEvent("e1", 80)}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if az.tokenCalls != 2 {
		t.Errorf("token calls = %d, want 2 (one refresh)", az.tokenCalls)
	}
	if last := az.ingests[len(az.ingests)-1]; last.auth != "Bearer tok-2" {
		t.Errorf("retried with %q, want the fresh token", last.auth)
	}
}

func TestSentinelErrorsNameTheFix(t *testing.T) {
	az := newFakeAzure(t)
	az.replies = []int{http.StatusForbidden}
	err := az.sink(t).Send(context.Background(), "h", []store.Event{sampleEvent("e1", 80)})
	if err == nil || !strings.Contains(err.Error(), "Monitoring Metrics Publisher") {
		t.Errorf("403 err = %v", err)
	}
	if len(az.ingests) != 1 {
		t.Errorf("a 403 was retried %d times", len(az.ingests)-1)
	}

	az2 := newFakeAzure(t)
	az2.tokenStatus = http.StatusUnauthorized
	err = az2.sink(t).Send(context.Background(), "h", []store.Event{sampleEvent("e1", 80)})
	if err == nil || !strings.Contains(err.Error(), "AADSTS7000215") {
		t.Errorf("token err = %v", err)
	}
	if strings.Contains(fmt.Sprint(err), "s3cret-value") || strings.Contains(fmt.Sprint(err), "Trace ID") {
		t.Errorf("token err carries more than the first line: %v", err)
	}
}

func TestSentinelSplitsBatchesUnderTheRequestLimit(t *testing.T) {
	az := newFakeAzure(t)
	old := sentinelMaxBody
	sentinelMaxBody = 1500
	t.Cleanup(func() { sentinelMaxBody = old })

	var events []store.Event
	for i := 0; i < 6; i++ {
		events = append(events, sampleEvent(fmt.Sprintf("e%d", i), 50))
	}
	if err := az.sink(t).Send(context.Background(), "h", events); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(az.ingests) < 2 {
		t.Fatalf("one request for %d events over the limit", len(events))
	}
	total := 0
	for _, in := range az.ingests {
		total += len(in.rows)
	}
	if total != len(events) {
		t.Errorf("delivered %d rows, want %d", total, len(events))
	}
}

func TestParseSentinelConfig(t *testing.T) {
	good := SentinelConfig{TenantID: testEntraTenant, ClientID: testClientID, DCRImmutableID: testDCR}
	raw, _ := json.Marshal(good)
	c, err := ParseSentinelConfig(raw)
	if err != nil {
		t.Fatalf("good config: %v", err)
	}
	if c.EventsStream != SentinelEventsStream || c.IncidentsStream != SentinelIncidentsStream {
		t.Errorf("defaults not filled: %+v", c)
	}
	for name, bad := range map[string]SentinelConfig{
		"tenant": {TenantID: "contoso", ClientID: testClientID, DCRImmutableID: testDCR},
		"client": {TenantID: testEntraTenant, ClientID: "x", DCRImmutableID: testDCR},
		"dcr":    {TenantID: testEntraTenant, ClientID: testClientID, DCRImmutableID: "my-rule"},
		"stream": {TenantID: testEntraTenant, ClientID: testClientID, DCRImmutableID: testDCR, EventsStream: "DSSOne"},
	} {
		raw, _ := json.Marshal(bad)
		if _, err := ParseSentinelConfig(raw); err == nil {
			t.Errorf("%s: bad config accepted", name)
		}
	}
	if _, err := NewSink(Destination{Kind: KindSentinel, URL: "https://dce.example", Config: raw}); err == nil {
		t.Error("a Sentinel sink without its client secret was built")
	}
	if _, err := NewSink(Destination{Kind: KindSentinel, URL: "http://dce.example", Secret: []byte("x"), Config: raw}); err == nil {
		t.Error("a plaintext Sentinel endpoint was accepted on the public policy")
	}
}

// The forwarder end to end: events and incidents both reach their streams,
// each on its own cursor, the user shown as the tenant's lists show it; and
// a refusal is recorded on the destination with neither cursor moving.
func TestForwarderDeliversEventsAndIncidentsToSentinel(t *testing.T) {
	az := newFakeAzure(t)
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "sentinel-"+uuid.NewString()[:8])
	device, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "SNT-1", Hostname: "snt.bank.example", OS: "windows"})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := sealer.Seal(ctx, []byte("s3cret-value"))
	if err != nil {
		t.Fatal(err)
	}
	// Unique per run: Pass walks every tenant on a shared database.
	dce := az.srv.URL + "/?run=" + uuid.NewString()[:8]
	dest, err := env.DB.PutSIEMDestination(ctx, store.SIEMDestination{
		TenantID: tenant.ID, Name: "sentinel", Kind: KindSentinel, URL: dce,
		SecretSealed: secret, MinRisk: 0, Enabled: true, Config: az.config(),
	}, nil)
	if err != nil {
		t.Fatalf("put destination: %v", err)
	}

	fwd := NewForwarder(env.DB, "dlp.example", ReachPrivate, sealer)
	fwd.newSink = func(d Destination) (Sink, error) {
		if d.URL != dce {
			return &recordingSink{}, nil
		}
		return NewSink(d)
	}

	at := time.Now().Add(-time.Hour)
	res, err := env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: "snt-1", DeviceID: device.ID, OccurredAt: at, Channel: "usb", Operation: "copy",
		ActorUser: `CORP\priya`, ObjectPath: `C:\Users\priya\export.csv`, Verdict: "block", Enforced: true,
		CreateIncident: true, Severity: "high",
	}, func(int) (int, json.RawMessage) { return 85, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	admin := env.AdminConn(t)
	for _, q := range []string{
		`update events set received_at = now() - interval '1 hour' where tenant_id = $1`,
		`update incidents set updated_at = now() - interval '1 hour' where tenant_id = $1`,
		`update siem_destinations set cursor_at = now() - interval '1 day', incident_cursor_at = now() - interval '1 day' where tenant_id = $1`,
	} {
		if _, err := admin.Exec(ctx, q, tenant.ID); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	// First pass: the workspace refuses the token's permissions.
	az.replies = []int{http.StatusForbidden}
	if err := fwd.Pass(ctx, quietLog()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	stored, _ := env.DB.ListSIEMDestinations(ctx, tenant.ID)
	if len(stored) != 1 || !strings.Contains(stored[0].LastError, "Monitoring Metrics Publisher") {
		t.Fatalf("failure not recorded: %+v", stored)
	}
	if stored[0].SentTotal != 0 {
		t.Errorf("sent_total moved on a failure: %d", stored[0].SentTotal)
	}

	// Second pass: accepted. Both streams get their row.
	az.mu.Lock()
	az.ingests = nil
	az.mu.Unlock()
	if err := fwd.Pass(ctx, quietLog()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	az.mu.Lock()
	byStream := map[string][]map[string]any{}
	for _, in := range az.ingests {
		stream := in.path[strings.LastIndex(in.path, "/")+1:]
		byStream[stream] = append(byStream[stream], in.rows...)
	}
	az.mu.Unlock()
	if len(byStream[SentinelEventsStream]) != 1 || byStream[SentinelEventsStream][0]["EventId"] != "snt-1" {
		t.Fatalf("events stream got %v", byStream[SentinelEventsStream])
	}
	incs := byStream[SentinelIncidentsStream]
	if len(incs) != 1 || incs[0]["IncidentId"] != res.IncidentID.String() || incs[0]["Status"] == "" {
		t.Fatalf("incidents stream got %v", incs)
	}
	if incs[0]["Hostname"] != "snt.bank.example" {
		t.Errorf("incident row = %v", incs[0])
	}
	after, _ := env.DB.ListSIEMDestinations(ctx, tenant.ID)
	if after[0].LastError != "" || after[0].SentTotal != 2 {
		t.Errorf("after delivery: last_error %q, sent_total %d", after[0].LastError, after[0].SentTotal)
	}

	// Third pass: nothing new, nothing sent.
	az.mu.Lock()
	az.ingests = nil
	az.mu.Unlock()
	if err := fwd.Pass(ctx, quietLog()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if len(az.ingests) != 0 {
		t.Errorf("a pass with nothing due sent %d requests", len(az.ingests))
	}
	_ = dest
}
