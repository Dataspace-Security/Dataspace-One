package isolation

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// The Windows Filtering Platform cannot run here. The filter plan is built
// apart from the calls into fwpuclnt.dll, and the apply and release logic
// runs against fakeBFE, a stand-in for the Base Filtering Engine's persistent
// store: what is in it survives the "process" that put it there.

const agentExe = `C:\Program Files\Dataspace One\dssone-agent.exe`

type fakeFilter struct {
	provider wfpGUID
	f        wfpFilter
}

type bfeState struct {
	provider, sublayer bool
	filters            map[wfpGUID]fakeFilter
}

func (s bfeState) clone() bfeState {
	c := s
	c.filters = map[wfpGUID]fakeFilter{}
	for k, v := range s.filters {
		c.filters[k] = v
	}
	return c
}

type fakeBFE struct {
	st      bfeState
	next    uint32
	opens   int
	stopped bool // the Base Filtering Engine service is stopped
	// failAddAfter fails the AddFilter after this many have succeeded in
	// one session; <0 never.
	failAddAfter int
}

func newFakeBFE() *fakeBFE {
	b := &fakeBFE{st: bfeState{filters: map[wfpGUID]fakeFilter{}}, failAddAfter: -1}
	// Someone else's filter, which no apply or release of ours may touch.
	b.next++
	b.st.filters[wfpGUID{Data1: b.next}] = fakeFilter{provider: mustGUID("11111111-2222-3333-4444-555555555555"),
		f: wfpFilter{Name: "another product", Layer: wfpLayerConnectV4, Action: wfpActionPermit}}
	return b
}

func (b *fakeBFE) open() (wfpEngine, error) {
	if b.stopped {
		return nil, errors.New("FwpmEngineOpen0: 0x000006d9 (There are no more endpoints available from the endpoint mapper.)")
	}
	b.opens++
	return &fakeWFP{bfe: b}, nil
}

func (b *fakeBFE) ours() []wfpFilter {
	var out []wfpFilter
	for _, f := range b.st.filters {
		if f.provider == wfpProviderKey {
			out = append(out, f.f)
		}
	}
	return out
}

// decide is what our sublayer decides for a connection: the action of the
// highest-weight matching filter, or 0 when none matches.
func (b *fakeBFE) decide(image string, addr netip.Addr, port uint16, proto uint8) uint32 {
	var best *wfpFilter
	for _, ff := range b.st.filters {
		f := ff.f
		if ff.provider != wfpProviderKey || !matches(f, image, addr, port, proto) {
			continue
		}
		if best == nil || f.Weight > best.Weight {
			best = &f
		}
	}
	if best == nil {
		return 0
	}
	return best.Action
}

// matches applies WFP's rule: conditions on one field are ORed, on different
// fields ANDed.
func matches(f wfpFilter, image string, addr netip.Addr, port uint16, proto uint8) bool {
	layer := wfpLayerConnectV4
	if addr.Is6() {
		layer = wfpLayerConnectV6
	}
	if f.Layer != layer {
		return false
	}
	byField := map[wfpCondKind]bool{}
	seen := map[wfpCondKind]bool{}
	for _, c := range f.Conditions {
		seen[c.Kind] = true
		var ok bool
		switch c.Kind {
		case wfpCondProtocol:
			ok = c.Protocol == proto
		case wfpCondRemoteAddr:
			ok = c.Addr.Contains(addr)
		case wfpCondRemotePort:
			ok = c.Port == port
		case wfpCondAppID:
			// FwpmGetAppIdFromFileName0 is a function of the path alone.
			ok = c.AppPath == image
		}
		byField[c.Kind] = byField[c.Kind] || ok
	}
	for k := range seen {
		if !byField[k] {
			return false
		}
	}
	return true
}

type fakeWFP struct {
	bfe   *fakeBFE
	snap  *bfeState
	added int
}

func (e *fakeWFP) Begin() error {
	if e.snap != nil {
		return errors.New("nested transaction")
	}
	s := e.bfe.st.clone()
	e.snap = &s
	return nil
}

func (e *fakeWFP) Commit() error {
	if e.snap == nil {
		return errors.New("no transaction")
	}
	e.snap = nil
	return nil
}

func (e *fakeWFP) Abort() error {
	if e.snap != nil {
		e.bfe.st, e.snap = *e.snap, nil
	}
	return nil
}

func (e *fakeWFP) ProviderExists() (bool, error) { return e.bfe.st.provider, nil }
func (e *fakeWFP) SublayerExists() (bool, error) { return e.bfe.st.sublayer, nil }

func (e *fakeWFP) AddProvider() error {
	if e.bfe.st.provider {
		return errors.New("FWP_E_ALREADY_EXISTS")
	}
	e.bfe.st.provider = true
	return nil
}

func (e *fakeWFP) AddSublayer() error {
	if !e.bfe.st.provider {
		return errors.New("FWP_E_PROVIDER_NOT_FOUND")
	}
	if e.bfe.st.sublayer {
		return errors.New("FWP_E_ALREADY_EXISTS")
	}
	e.bfe.st.sublayer = true
	return nil
}

func (e *fakeWFP) DeleteSublayer() error {
	for _, f := range e.bfe.st.filters {
		if f.provider == wfpProviderKey {
			return errors.New("FWP_E_IN_USE")
		}
	}
	e.bfe.st.sublayer = false
	return nil
}

func (e *fakeWFP) DeleteProvider() error {
	if e.bfe.st.sublayer {
		return errors.New("FWP_E_IN_USE")
	}
	e.bfe.st.provider = false
	return nil
}

func (e *fakeWFP) AddFilter(f wfpFilter) error {
	if !e.bfe.st.sublayer {
		return errors.New("FWP_E_SUBLAYER_NOT_FOUND")
	}
	if e.bfe.failAddAfter >= 0 && e.added >= e.bfe.failAddAfter {
		return errors.New("FWP_E_INVALID_PARAMETER")
	}
	e.added++
	e.bfe.next++
	e.bfe.st.filters[wfpGUID{Data1: e.bfe.next}] = fakeFilter{provider: wfpProviderKey, f: f}
	return nil
}

func (e *fakeWFP) OurFilters() ([]wfpGUID, error) {
	var out []wfpGUID
	for k, f := range e.bfe.st.filters {
		if f.provider == wfpProviderKey {
			out = append(out, k)
		}
	}
	return out, nil
}

func (e *fakeWFP) DeleteFilter(k wfpGUID) error {
	if _, ok := e.bfe.st.filters[k]; !ok {
		return errors.New("FWP_E_FILTER_NOT_FOUND")
	}
	delete(e.bfe.st.filters, k)
	return nil
}

func (e *fakeWFP) Close() error {
	if e.snap != nil {
		// Closing a session with an open transaction aborts it.
		return e.Abort()
	}
	return nil
}

// --- The filter plan ---------------------------------------------------------

func condKinds(f wfpFilter) map[wfpCondKind]int {
	out := map[wfpCondKind]int{}
	for _, c := range f.Conditions {
		out[c.Kind]++
	}
	return out
}

func TestWFPFilterPlanPermitsTheAgentAndBlocksEveryoneElse(t *testing.T) {
	filters, err := WFPFilters(proxyPlan(Self{UID: -1}), agentExe)
	if err != nil {
		t.Fatal(err)
	}
	// Three control path destinations (proxy, control plane v4 and v6), a
	// permit and a block each; nothing for the administrator's exception.
	if len(filters) != 6 {
		t.Fatalf("%d filters: %+v", len(filters), filters)
	}
	type key struct {
		addr string
		port uint16
	}
	perDest := map[key][]wfpFilter{}
	for _, f := range filters {
		var k key
		for _, c := range f.Conditions {
			switch c.Kind {
			case wfpCondRemoteAddr:
				k.addr = c.Addr.String()
				if c.Addr.Addr().Is6() != (f.Layer == wfpLayerConnectV6) {
					t.Errorf("%s in the wrong layer %s", c.Addr, f.Layer)
				}
			case wfpCondRemotePort:
				k.port = c.Port
			}
		}
		perDest[k] = append(perDest[k], f)
	}
	want := map[key]wfpGUID{
		{"10.1.1.1/32", 3128}:    wfpLayerConnectV4,
		{"203.0.113.10/32", 443}: wfpLayerConnectV4,
		{"2001:db8::5/128", 443}: wfpLayerConnectV6,
	}
	for k, layer := range want {
		fs := perDest[k]
		if len(fs) != 2 {
			t.Fatalf("%v: %d filters", k, len(fs))
		}
		var permit, block *wfpFilter
		for i := range fs {
			if fs[i].Layer != layer {
				t.Errorf("%v: layer %s", k, fs[i].Layer)
			}
			switch fs[i].Action {
			case wfpActionPermit:
				permit = &fs[i]
			case wfpActionBlock:
				block = &fs[i]
			}
		}
		if permit == nil || block == nil {
			t.Fatalf("%v: want one permit and one block: %+v", k, fs)
		}
		if permit.Weight <= block.Weight {
			t.Errorf("%v: the agent's permit (%d) must outweigh the block (%d)", k, permit.Weight, block.Weight)
		}
		// A hard permit, so a lower sublayer's ordinary block cannot stop
		// the agent; an ordinary (by default hard) block, persistent both.
		if permit.Flags != wfpFlagPersistent|wfpFlagClearActionRight {
			t.Errorf("%v: permit flags %#x", k, permit.Flags)
		}
		if block.Flags != wfpFlagPersistent {
			t.Errorf("%v: block flags %#x", k, block.Flags)
		}
		pk, bk := condKinds(*permit), condKinds(*block)
		if pk[wfpCondAppID] != 1 || pk[wfpCondRemoteAddr] != 1 || pk[wfpCondRemotePort] != 1 || pk[wfpCondProtocol] != 2 {
			t.Errorf("%v: permit conditions %v", k, pk)
		}
		if bk[wfpCondAppID] != 0 || bk[wfpCondRemoteAddr] != 1 || bk[wfpCondRemotePort] != 1 || bk[wfpCondProtocol] != 2 {
			t.Errorf("%v: block conditions %v", k, bk)
		}
		for _, c := range permit.Conditions {
			if c.Kind == wfpCondAppID && c.AppPath != agentExe {
				t.Errorf("%v: permit for %q", k, c.AppPath)
			}
		}
	}

	if _, err := WFPFilters(proxyPlan(Self{UID: -1}), ""); err == nil {
		t.Error("a plan with no agent executable was built")
	}
	// A destination without a port is the whole address, still TCP and UDP.
	filters, _ = WFPFilters(Plan{Allow: []Endpoint{{Prefix: netip.MustParsePrefix("10.9.0.0/16"), AgentOnly: true}}}, agentExe)
	if len(filters) != 2 || condKinds(filters[1])[wfpCondRemotePort] != 0 || condKinds(filters[1])[wfpCondProtocol] != 2 {
		t.Errorf("portless destination: %+v", filters)
	}
}

func TestWFPKeysAndWeights(t *testing.T) {
	for g, s := range map[wfpGUID]string{
		wfpLayerConnectV4:  "c38d57d1-05a7-4c33-904f-7fbceee60e82",
		wfpLayerConnectV6:  "4a72393b-319f-44bc-84c3-ba54dcb3b6b4",
		wfpFieldRemoteAddr: "b235ae9a-1d64-49b8-a44c-5ff3d9095045",
		wfpFieldRemotePort: "c35a604d-d22b-4e1a-91b4-68f674ee674b",
		wfpFieldProtocol:   "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7",
		wfpFieldAppID:      "d78e1e87-8644-4ea5-9437-d809ecefc971",
		wfpProviderKey:     "cb5278c7-4cd5-459c-90a7-0b844a270289",
		wfpSublayerKey:     "a3e4dc21-808a-4240-b3d3-27754108144a",
	} {
		if g.String() != s {
			t.Errorf("GUID %s, want %s", g, s)
		}
	}
	if wfpSublayerWeight != 0xFFFF {
		t.Errorf("sublayer weight %#x: it must be evaluated before every other provider's", wfpSublayerWeight)
	}
	if wfpPermitWeight > 15 || wfpBlockWeight >= wfpPermitWeight {
		t.Errorf("filter weights %d/%d", wfpPermitWeight, wfpBlockWeight)
	}
}

// --- Apply and release against the fake engine ------------------------------

func TestWFPApplyReplacesOurFiltersInOneTransaction(t *testing.T) {
	bfe := newFakeBFE()
	filters, _ := WFPFilters(proxyPlan(Self{UID: -1}), agentExe)
	for i := 0; i < 2; i++ {
		if err := wfpApply(bfe.open, filters); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(bfe.ours()); n != 6 {
		t.Fatalf("after two applies: %d of our filters, want 6", n)
	}
	if !bfe.st.provider || !bfe.st.sublayer || len(bfe.st.filters) != 7 {
		t.Fatalf("store: %+v", bfe.st)
	}
	proxy := netip.MustParseAddr("10.1.1.1")
	if got := bfe.decide(agentExe, proxy, 3128, ipProtoTCP); got != wfpActionPermit {
		t.Errorf("agent to the proxy: %#x", got)
	}
	if got := bfe.decide(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, proxy, 3128, ipProtoTCP); got != wfpActionBlock {
		t.Errorf("powershell to the proxy: %#x", got)
	}
	if got := bfe.decide(`C:\Program Files\Google\Chrome\Application\chrome.exe`, netip.MustParseAddr("2001:db8::5"), 443, ipProtoUDP); got != wfpActionBlock {
		t.Errorf("a browser to the control plane over QUIC: %#x", got)
	}

	// A failure part way leaves the set that was in force.
	bfe.failAddAfter = 3
	if err := wfpApply(bfe.open, filters[:4]); err == nil {
		t.Fatal("a failed add was not reported")
	}
	if n := len(bfe.ours()); n != 6 {
		t.Errorf("after a failed apply: %d of our filters, want the previous 6", n)
	}
}

func TestWFPReleaseNeedsNothingInMemory(t *testing.T) {
	bfe := newFakeBFE()
	filters, _ := WFPFilters(proxyPlan(Self{UID: -1}), agentExe)
	if err := wfpApply(bfe.open, filters); err != nil {
		t.Fatal(err)
	}
	// The agent crashes: nothing of it is left but what is in the engine,
	// which still blocks every other program.
	if got := bfe.decide("other.exe", netip.MustParseAddr("10.1.1.1"), 3128, ipProtoTCP); got != wfpActionBlock {
		t.Fatalf("after a crash, another program to the proxy: %#x", got)
	}
	// A fresh process -- a restarted agent or `isolation release` -- with a
	// backend that never applied anything.
	b := &windowsBackend{run: (&fakeRun{}).run, wfp: bfe.open}
	if err := b.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(bfe.ours()); n != 0 || bfe.st.provider || bfe.st.sublayer {
		t.Errorf("left behind: %d filters, provider %v, sublayer %v", n, bfe.st.provider, bfe.st.sublayer)
	}
	if len(bfe.st.filters) != 1 {
		t.Errorf("another product's filter was touched: %+v", bfe.st.filters)
	}
	// Releasing again, with nothing there, is not an error.
	if err := b.Remove(context.Background()); err != nil {
		t.Errorf("second release: %v", err)
	}
}

func TestUninstallRemovesTheWFPFilters(t *testing.T) {
	bfe := newFakeBFE()
	filters, _ := WFPFilters(proxyPlan(Self{UID: -1}), agentExe)
	if err := wfpApply(bfe.open, filters); err != nil {
		t.Fatal(err)
	}
	old := platformWFP
	platformWFP = bfe.open
	t.Cleanup(func() { platformWFP = old })
	if err := RemoveAll(context.Background(), "windows", (&fakeRun{}).run, nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(bfe.ours()); n != 0 || bfe.st.provider {
		t.Errorf("uninstall left %d filters (provider %v)", n, bfe.st.provider)
	}
}

func TestWFPReleaseReportsAStoppedEngine(t *testing.T) {
	bfe := newFakeBFE()
	bfe.stopped = true
	if err := (&windowsBackend{run: (&fakeRun{}).run, wfp: bfe.open}).Remove(context.Background()); err == nil {
		t.Error("a release that could not reach the filter engine reported success")
	}
}

// --- Scope ------------------------------------------------------------------

func TestWindowsScopeIsTheAgentOnlyWhenTheFiltersAreIn(t *testing.T) {
	ctx := context.Background()
	bfe := newFakeBFE()
	b := &windowsBackend{run: (&fakeRun{}).run, wfp: bfe.open}
	if s := b.Scope(); s != protocol.IsolationScopeAll {
		t.Errorf("before any apply: %q", s)
	}
	if err := b.Apply(ctx, proxyPlan(Self{UID: -1, Image: agentExe})); err != nil {
		t.Fatal(err)
	}
	if s := b.Scope(); s != protocol.IsolationScopeAgent || b.ScopeError() != nil {
		t.Errorf("filters written: scope %q (%v)", s, b.ScopeError())
	}

	// The Base Filtering Engine is stopped: the block rules still go in,
	// and the scope falls back to every program -- never a stale "agent".
	bfe.stopped = true
	f := &fakeRun{}
	b.run = f.run
	if err := b.Apply(ctx, proxyPlan(Self{UID: -1, Image: agentExe})); err != nil {
		t.Fatalf("a WFP failure failed the isolation: %v", err)
	}
	if s := b.Scope(); s != protocol.IsolationScopeAll || b.ScopeError() == nil {
		t.Errorf("WFP failed: scope %q (%v)", s, b.ScopeError())
	}
	if len(f.calls) < 4 {
		t.Errorf("the block rules were not written: %v", f.calls)
	}

	// No executable to name: the same.
	bfe.stopped = false
	if err := b.Apply(ctx, proxyPlan(Self{UID: -1})); err != nil {
		t.Fatal(err)
	}
	if s := b.Scope(); s != protocol.IsolationScopeAll {
		t.Errorf("no image: scope %q", s)
	}

	// This build's default: no WFP at all off Windows.
	if err := (&windowsBackend{run: (&fakeRun{}).run}).Apply(ctx, proxyPlan(Self{UID: -1, Image: agentExe})); err != nil {
		t.Fatal(err)
	}
}

// --- Self-update -------------------------------------------------------------

// The permit names the agent by its executable's path. An update swaps the
// new binary in at that same path, so the updated agent still matches the
// permit written before the update, even before (or without) a re-apply.
func TestAnUpdatedAgentStillMatchesItsPermit(t *testing.T) {
	dir := t.TempDir()
	paths := selfupdate.Paths{Exe: filepath.Join(dir, "dssone-agent.exe")}
	if err := os.WriteFile(paths.Exe, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	bfe := newFakeBFE()
	b := &windowsBackend{run: (&fakeRun{}).run, wfp: bfe.open}
	if err := b.Apply(context.Background(), proxyPlan(Self{UID: -1, Image: paths.Exe})); err != nil {
		t.Fatal(err)
	}

	if err := paths.InPlace(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Staged(), []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := selfupdate.Install(paths.Exe, paths.Staged(), paths.Previous(), true); err != nil {
		t.Fatal(err)
	}

	proxy := netip.MustParseAddr("10.1.1.1")
	if got := bfe.decide(paths.Exe, proxy, 3128, ipProtoTCP); got != wfpActionPermit {
		t.Errorf("the updated agent, before re-applying: %#x", got)
	}
	// What the in-place rule guards against: an agent run from anywhere else
	// is not the agent as far as the filters are concerned.
	if got := bfe.decide(paths.Staged(), proxy, 3128, ipProtoTCP); got != wfpActionBlock {
		t.Errorf("an agent run from the staged path: %#x", got)
	}

	// The updated agent re-applies on start: one set, same permit.
	b2 := &windowsBackend{run: (&fakeRun{}).run, wfp: bfe.open}
	if err := b2.Apply(context.Background(), proxyPlan(Self{UID: -1, Image: paths.Exe})); err != nil {
		t.Fatal(err)
	}
	if n := len(bfe.ours()); n != 6 || b2.Scope() != protocol.IsolationScopeAgent {
		t.Errorf("after the restart: %d filters, scope %q", n, b2.Scope())
	}
	if got := bfe.decide(paths.Exe, proxy, 3128, ipProtoTCP); got != wfpActionPermit {
		t.Errorf("the updated agent, after re-applying: %#x", got)
	}
}

func TestAgentImageIsWhatTheUpdaterSwaps(t *testing.T) {
	img := AgentImage()
	if img == "" {
		t.Skip("no executable path on this platform")
	}
	exe, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if img != exe {
		t.Errorf("AgentImage = %q, want %q", img, exe)
	}
	if DetectSelf().Image != img {
		t.Error("DetectSelf does not carry the agent image")
	}
}
