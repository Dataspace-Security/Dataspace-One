package breaker

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newReg() (*Registry, *clock) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	r := New()
	r.SetClock(c.now)
	r.SetPolicy(3, 10*time.Second)
	return r, c
}

func TestOpensAfterThresholdAndRecoversThroughHalfOpen(t *testing.T) {
	r, c := newReg()
	b := r.Get("siem", "splunk.example")
	boom := errors.New("connection refused")
	for range 3 {
		if err := b.Allow(); err != nil {
			t.Fatalf("closed breaker refused: %v", err)
		}
		b.Failure(boom)
	}
	if err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatalf("want open after 3 failures, got %v", err)
	}
	c.t = c.t.Add(11 * time.Second)
	if err := b.Allow(); err != nil {
		t.Fatalf("want a trial after the cool-down, got %v", err)
	}
	// A second caller during the trial is refused.
	if err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatalf("want only one trial in flight, got %v", err)
	}
	b.Success()
	if err := b.Allow(); err != nil {
		t.Fatalf("want closed after a successful trial, got %v", err)
	}
	if st := r.Snapshot()[0]; st.State != Closed || st.Opens != 1 {
		t.Fatalf("snapshot = %+v", st)
	}
}

func TestFailedTrialDoublesCooldown(t *testing.T) {
	r, c := newReg()
	b := r.Get("kms", "vault")
	for range 3 {
		_ = b.Allow()
		b.Failure(errors.New("x"))
	}
	c.t = c.t.Add(11 * time.Second)
	if err := b.Allow(); err != nil {
		t.Fatal(err)
	}
	b.Failure(errors.New("still down"))
	c.t = c.t.Add(11 * time.Second)
	if err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatalf("cool-down should have doubled to 20s, got %v", err)
	}
	c.t = c.t.Add(10 * time.Second)
	if err := b.Allow(); err != nil {
		t.Fatalf("want trial after the doubled cool-down, got %v", err)
	}
}

func TestTransportCountsServerErrorsNotClientErrors(t *testing.T) {
	var status atomic.Int32
	status.Store(500)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	r, _ := newReg()
	reg := metrics.New()
	r.SetMetrics(reg)
	client := &http.Client{Transport: r.Transport("ticketing", http.DefaultTransport)}
	for range 3 {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if _, err := client.Get(srv.URL); err == nil || !errors.Is(err, ErrOpen) {
		t.Fatalf("want open, got %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("an open breaker must not send: hits=%d", hits.Load())
	}
	if !strings.Contains(reg.Render(), `dssone_circuit_breakers_open{kind="ticketing"} 1`) {
		t.Fatalf("gauge not published:\n%s", reg.Render())
	}

	// A 4xx is the destination answering: it never opens a breaker.
	r2, _ := newReg()
	status.Store(401)
	client2 := &http.Client{Transport: r2.Transport("ticketing", http.DefaultTransport)}
	for range 5 {
		resp, err := client2.Get(srv.URL)
		if err != nil {
			t.Fatalf("4xx opened the breaker: %v", err)
		}
		resp.Body.Close()
	}
}

func TestBreakersAreIndependentPerHost(t *testing.T) {
	r, _ := newReg()
	for range 3 {
		b := r.Get("siem", "a")
		_ = b.Allow()
		b.Failure(errors.New("x"))
	}
	if err := r.Get("siem", "b").Allow(); err != nil {
		t.Fatalf("host b must be unaffected by host a: %v", err)
	}
	if got := r.Snapshot(); got[0].Name != "siem:a" || got[0].State != Open {
		t.Fatalf("open breakers sort first: %+v", got)
	}
}

func TestDoOnlyCountsRetryableErrors(t *testing.T) {
	r, _ := newReg()
	denied := errors.New("denied")
	for range 5 {
		_ = r.Do("kms", "k", func(err error) bool { return !errors.Is(err, denied) }, func() error { return denied })
	}
	if err := r.Get("kms", "k").Allow(); err != nil {
		t.Fatalf("a refusal must not open the breaker: %v", err)
	}
}
