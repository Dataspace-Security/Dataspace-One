package decision_test

import (
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
)

// onceStore is a single-use grant store with the agent store's semantics
// (internal/agent/exceptions.Store): Grants leaves out what is spent or
// claimed, Claim takes a grant for one decision, settling spends or returns
// it. It is also the BundleSource, laying its grants over the bundle the
// way the agent's grantedBundles does.
type onceStore struct {
	bundle *policy.Bundle
	mu     sync.Mutex
	grants []policy.Grant
	spent  map[string]bool
	held   map[string]bool
}

func newOnceStore(b *policy.Bundle, g ...policy.Grant) *onceStore {
	return &onceStore{bundle: b, grants: g, spent: map[string]bool{}, held: map[string]bool{}}
}

func (s *onceStore) Bundle() *policy.Bundle {
	s.mu.Lock()
	defer s.mu.Unlock()
	var live []policy.Grant
	for _, g := range s.grants {
		if g.Once && (s.spent[g.ID] || s.held[g.ID]) {
			continue
		}
		live = append(live, g)
	}
	return s.bundle.WithGrants(live)
}

func (s *onceStore) Claim(id string) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.grants {
		if g.ID != id || !g.Once {
			continue
		}
		if s.spent[id] || s.held[id] {
			return false, false
		}
		s.held[id] = true
		return true, true
	}
	return false, true
}

func (s *onceStore) ConsumeOnce(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.held, id)
	if s.spent[id] {
		return false
	}
	s.spent[id] = true
	return true
}

func (s *onceStore) Release(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.held, id)
}

func onceGrant() policy.Grant {
	return policy.Grant{
		ID: "exception:once", PolicyID: "pol-usb", Devices: []string{"dev-1"},
		Expires: time.Now().Add(24 * time.Hour), Once: true,
	}
}

func onceLoop(s *onceStore) *decision.Loop {
	return decision.New(s, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1", DefaultUser: "samiran@bank.example",
		Grants: s, Enforce: true,
	})
}

// L-3 (final review 2): in monitor mode, or while enforcement is suppressed,
// the operation goes ahead whatever the grant says, so a grant waived
// nothing and must not be spent: "approve once" stays for the operation the
// person asked about.
func TestASingleUseGrantIsNotSpentWhenNothingWasEnforced(t *testing.T) {
	for _, c := range []struct {
		name     string
		enforce  bool
		suppress bool
	}{
		{"monitor mode", false, false},
		{"enforcement suppressed", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newOnceStore(blockRestrictedToUSB(), onceGrant())
			loop := decision.New(s, decision.Options{
				AgentVersion: "test", DeviceID: "dev-1", DefaultUser: "samiran@bank.example",
				Grants: s, Enforce: c.enforce,
			})
			loop.SetSuppressed(c.suppress)
			path, size := writeFile(t, "m.csv", "name,aadhaar\nA,"+synthAadhaar(t)+"\n")
			r, err := loop.Evaluate(usbCopy(path, size))
			if err != nil {
				t.Fatal(err)
			}
			if !r.HoldsGrants() {
				t.Fatal("no grant held")
			}
			loop.Settle(r, !r.Applied) // what the agent and the shim do
			if s.spent["exception:once"] || s.held["exception:once"] {
				t.Fatalf("spent=%v held=%v: the grant was spent on an operation nothing would have stopped", s.spent, s.held)
			}
		})
	}
	// Enforcing, the same operation spends it.
	s := newOnceStore(blockRestrictedToUSB(), onceGrant())
	loop := onceLoop(s)
	path, size := writeFile(t, "e.csv", "name,aadhaar\nA,"+synthAadhaar(t)+"\n")
	r, _ := loop.Evaluate(usbCopy(path, size))
	loop.Settle(r, !r.Applied)
	if !s.spent["exception:once"] {
		t.Error("enforcing: the grant was not spent on the operation it let through")
	}
}

// M8: several copies decided at the same moment share one "approve once":
// exactly one is waived, every other one is blocked.
func TestOneSingleUseGrantWaivesExactlyOneConcurrentDecision(t *testing.T) {
	s := newOnceStore(blockRestrictedToUSB(), onceGrant())
	loop := onceLoop(s)
	const n = 16
	paths := make([]string, n)
	sizes := make([]int64, n)
	for i := range paths {
		// Distinct content per file, so the verdict cache cannot be what
		// serialises them.
		paths[i], sizes[i] = writeFile(t, "c.csv", "name,aadhaar\nA "+string(rune('a'+i))+","+synthAadhaar(t)+"\n")
	}
	results := make([]decision.Result, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r, err := loop.Evaluate(usbCopy(paths[i], sizes[i]))
			if err != nil {
				t.Error(err)
			}
			results[i] = r
		}(i)
	}
	close(start)
	wg.Wait()
	waived := 0
	for _, r := range results {
		switch {
		case r.Verdict == policy.Block && !r.HoldsGrants():
		case r.Verdict != policy.Block && r.HoldsGrants():
			waived++
		default:
			t.Errorf("verdict %q holds=%v", r.Verdict, r.HoldsGrants())
		}
	}
	if waived != 1 {
		t.Fatalf("%d decisions waived by one single-use grant, want 1", waived)
	}
	for _, r := range results {
		loop.Settle(r, true)
	}
	if !s.spent["exception:once"] {
		t.Error("the grant was not spent")
	}
	path, size := writeFile(t, "later.csv", "name,aadhaar\nB,"+synthAadhaar(t)+"\n")
	if r, _ := loop.Evaluate(usbCopy(path, size)); r.Verdict != policy.Block {
		t.Errorf("after the single use: %q, want block", r.Verdict)
	}
}

// H3 through the loop: a laxer policy matching too does not stop the grant
// being claimed and spent.
func TestASingleUseGrantIsClaimedWhenALaxerPolicyAlsoMatches(t *testing.T) {
	b := blockRestrictedToUSB()
	b.Policies = append(b.Policies, policy.Policy{
		ID: "pol-log", Version: 1, Name: "log usb", Enabled: true, Order: 200,
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: policy.Log},
	})
	s := newOnceStore(b, onceGrant())
	loop := onceLoop(s)
	path, size := writeFile(t, "c.csv", "name,aadhaar\nA,"+synthAadhaar(t)+"\n")
	r, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != policy.Log || !r.HoldsGrants() {
		t.Fatalf("verdict %q holds=%v, want log holding the grant", r.Verdict, r.HoldsGrants())
	}
	loop.Settle(r, true)
	if r2, _ := loop.Evaluate(usbCopy(path, size)); r2.Verdict != policy.Block {
		t.Errorf("same file again: %q, want block (the cached waiver must not outlive the grant)", r2.Verdict)
	}
}

// An operation that did not go ahead gives the grant back for the next one.
func TestARefusedOperationGivesTheGrantBack(t *testing.T) {
	s := newOnceStore(blockRestrictedToUSB(), onceGrant())
	loop := onceLoop(s)
	path, size := writeFile(t, "c.csv", "name,aadhaar\nA,"+synthAadhaar(t)+"\n")
	r, _ := loop.Evaluate(usbCopy(path, size))
	if !r.HoldsGrants() {
		t.Fatal("no grant held")
	}
	settle := loop.Settler(r)
	settle(false)
	settle(true) // a second settle does nothing
	if s.spent["exception:once"] || s.held["exception:once"] {
		t.Fatalf("spent=%v held=%v after a refusal", s.spent, s.held)
	}
	if r, _ := loop.Evaluate(usbCopy(path, size)); r.Verdict == policy.Block || !r.HoldsGrants() {
		t.Errorf("next attempt: %q holds=%v, want the grant to waive it", r.Verdict, r.HoldsGrants())
	}
}
