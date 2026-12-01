package browser_test

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// settleDecider hands out results holding a single-use grant and records how
// each was settled, in order.
type settleDecider struct {
	stubDecider
	mu      sync.Mutex
	settled []bool
	done    chan struct{}
}

func newSettleDecider(r browser.Result, delay time.Duration) *settleDecider {
	d := &settleDecider{done: make(chan struct{}, 8)}
	d.result, d.delay = r, delay
	return d
}

func (d *settleDecider) Evaluate(_ context.Context, obs collector.Observation) (browser.Result, error) {
	r, err := d.stubDecider.Evaluate(context.Background(), obs)
	r.Settle = func(taken bool) {
		d.mu.Lock()
		d.settled = append(d.settled, taken)
		d.mu.Unlock()
		d.done <- struct{}{}
	}
	return r, err
}

func (d *settleDecider) got() []bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]bool(nil), d.settled...)
}

func newServer2(d *settleDecider) *browser.Server {
	return browser.New(browser.Options{
		Decider: d,
		Log:     slog.New(slog.DiscardHandler),
		Now:     func() time.Time { return time.Date(2026, 9, 11, 10, 0, 0, 0, time.UTC) },
	})
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// M9: a single-use grant is spent only by an answer that let the operation
// go ahead; a refusal gives it back.
func TestTheGrantIsSpentOnlyWhenTheOperationIsAllowed(t *testing.T) {
	allowed := newSettleDecider(browser.Result{Verdict: policy.Log}, 0)
	if resp := newServer2(allowed).Handle(context.Background(), uploadRequest("x.csv", "data", "https://x.example/u")); !resp.Allow {
		t.Fatal("refused")
	}
	if got := allowed.got(); !equalBools(got, []bool{true}) {
		t.Errorf("allowed: settled %v, want [true]", got)
	}

	blocked := newSettleDecider(browser.Result{Verdict: policy.Block, Applied: true}, 0)
	if resp := newServer2(blocked).Handle(context.Background(), uploadRequest("x.csv", "data", "https://x.example/u")); resp.Allow {
		t.Fatal("allowed")
	}
	if got := blocked.got(); !equalBools(got, []bool{false}) {
		t.Errorf("blocked: settled %v, want [false]", got)
	}
}

// M9: a decide() that timed out answered without its result, so the late
// result gives back whatever it claimed.
func TestATimedOutDecisionGivesTheGrantBack(t *testing.T) {
	d := newSettleDecider(browser.Result{Verdict: policy.Log}, browser.Budget+200*time.Millisecond)
	resp := newServer2(d).Handle(context.Background(), uploadRequest("x.csv", "data", "https://x.example/u"))
	if resp.Reason != browser.ReasonUnavailable {
		t.Fatalf("reason %q, want unavailable", resp.Reason)
	}
	select {
	case <-d.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the late result was never settled")
	}
	if got := d.got(); !equalBools(got, []bool{false}) {
		t.Errorf("settled %v, want [false]", got)
	}
}

// A justify prompt holds the operation back: the first decision gives the
// grant back, and the answer that permits it spends it.
func TestAJustifyPromptSpendsTheGrantOnlyOnTheAnswer(t *testing.T) {
	d := newSettleDecider(browser.Result{Verdict: policy.Justify, Applied: true}, 0)
	s := newServer2(d)
	req := uploadRequest("customers.csv", "data", "https://mail.personal.example/send")
	if resp := s.Handle(context.Background(), req); resp.Allow {
		t.Fatal("the first ask should have refused")
	}
	if resp := s.Handle(context.Background(), browser.Request{ID: req.ID, Kind: browser.KindUpload, Justification: "CHG-1"}); !resp.Allow {
		t.Fatalf("justified upload refused (%s)", resp.Reason)
	}
	if got := d.got(); !equalBools(got, []bool{false, true}) {
		t.Errorf("settled %v, want [false true]", got)
	}
}
