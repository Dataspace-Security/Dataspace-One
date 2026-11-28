package exceptions

import (
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// M8: a single-use grant is claimed by one decision at a time. While held it
// is out of Grants for every other decision; released, it is back; spent, it
// is gone. A claim never settled lapses after ClaimTTL.
func TestASingleUseGrantIsClaimedByOneDecisionAtATime(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	exp := f.now.Add(24 * time.Hour)
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1, Grants: []protocol.ExceptionGrant{
		{ID: "exception:once", PolicyID: polA, Expires: exp, Once: true, Channels: []string{"ai_prompt"}},
		{ID: "exception:box", PolicyID: polB, Expires: exp},
	}})); err != nil {
		t.Fatal(err)
	}
	if g := s.Grants(f.now); len(g) != 2 || len(g[0].Channels) != 1 || g[0].Channels[0] != "ai_prompt" {
		t.Fatalf("grants = %+v, want the channel carried", g)
	}

	if held, ok := s.Claim("exception:box"); held || !ok {
		t.Errorf("time box: held=%v ok=%v, want never held, always available", held, ok)
	}

	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if held, ok := s.Claim("exception:once"); held && ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent claims won, want 1", wins)
	}
	if g := s.Grants(f.now); len(g) != 1 || g[0].ID != "exception:box" {
		t.Errorf("while claimed: %+v", g)
	}

	s.Release("exception:once")
	if g := s.Grants(f.now); len(g) != 2 {
		t.Errorf("after release: %+v", g)
	}

	// A claim nobody settled lapses.
	if held, _ := s.Claim("exception:once"); !held {
		t.Fatal("could not claim again")
	}
	f.now = f.now.Add(ClaimTTL)
	if g := s.Grants(f.now); len(g) != 2 {
		t.Errorf("after ClaimTTL: %+v", g)
	}

	if held, _ := s.Claim("exception:once"); !held {
		t.Fatal("could not claim after the lapse")
	}
	if !s.ConsumeOnce("exception:once") {
		t.Fatal("not spent")
	}
	if held, ok := s.Claim("exception:once"); held || ok {
		t.Errorf("spent grant: held=%v ok=%v", held, ok)
	}
}

// The notice for an "approve once" says it is a single use.
func TestASingleUseApprovalNoticeSaysOnce(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	exp := f.now.Add(24 * time.Hour)
	if err := s.Apply(f.doc(t, protocol.ExceptionGrants{Seq: 1,
		Grants: []protocol.ExceptionGrant{{ID: "exception:g1", ApprovalID: "a1", PolicyID: polA, Expires: exp, Once: true}},
		Decisions: []protocol.ExceptionDecision{
			{ApprovalID: "a1", Status: protocol.ApprovalStatusApproved, Expires: &exp, DecidedAt: f.now},
		}})); err != nil {
		t.Fatal(err)
	}
	n := s.TakeNotices()
	if len(n) != 1 || !n[0].Once {
		t.Fatalf("notices = %+v, want one marked once", n)
	}
}
