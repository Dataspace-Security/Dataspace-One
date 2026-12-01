package verdict

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
)

// Device-control rules end to end on the Linux enforcement path, short of
// the fanotify syscalls: a marked removable mount, the Request the enforcer
// builds for one open on it (mountRequest, which fanotify_linux.go's resolve
// calls), the verdict Server, and the real decision loop evaluating a bundle
// compiled from device-control rules exactly as the server compiles it.
//
// This is the phase's "done when" on the one system that can enforce today:
// a removable mount plus a read-only (or block) rule answers DENY on a write
// and ALLOW on a read, offline -- nothing here talks to a server -- and the
// decision carries the message that tells the person why.

type loopDecider struct {
	loop *decision.Loop
	mu   sync.Mutex
	last decision.Result
}

func (d *loopDecider) Evaluate(_ context.Context, obs collector.Observation) (Result, error) {
	r, err := d.loop.Evaluate(obs)
	if err != nil {
		return Result{}, err
	}
	d.mu.Lock()
	d.last = r
	d.mu.Unlock()
	return Result{Verdict: r.Verdict, Applied: r.Applied}, nil
}

type bundleOf struct{ b *policy.Bundle }

func (s bundleOf) Bundle() *policy.Bundle { return s.b }

// compileRules builds the bundle the server would sign for these rules, in
// this order, all enforcing.
func compileRules(t *testing.T, rules ...policy.DeviceRule) *policy.Bundle {
	t.Helper()
	var ps []policy.Policy
	specs := map[string]policy.DeviceRule{}
	for i, r := range rules {
		name := "rule-" + string(rune('a'+i))
		doc, err := r.Compile(name)
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, policy.Policy{ID: name, Version: 1, Name: name, Enabled: true,
			Order: (i + 1) * 10, Match: doc.Match, Action: doc.Action})
		specs[name] = *doc.DeviceControl
	}
	policy.ApplyDeviceControlOrder(ps, specs)
	return &policy.Bundle{Version: 1, Policies: ps, DefaultVerdict: policy.Log, FailOpen: true}
}

type stick struct {
	mount markedMount
	dir   string
}

// plugIn makes a writable removable mount backed by a temporary directory,
// with one existing file on it.
func plugIn(t *testing.T, serial string, encrypted *bool) stick {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "handbook.txt"), []byte("staff handbook, nothing sensitive\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return stick{dir: dir, mount: markedMount{
		mountPoint: mountPoint{Point: dir, Dev: "8:17", Flags: "rw,nosuid", FSType: "vfat", Source: "/dev/sdb1"},
		Channel:    collector.ChannelUSB, DestKind: "removable",
		Serial: serial, VID: "0781", PID: "5583", Encrypted: encrypted,
	}}
}

// open answers one open on the stick the way the enforcer does: a new file
// (zero bytes at open time) or an existing one.
func (s stick) open(t *testing.T, srv *Server, name string) Response {
	t.Helper()
	path := filepath.Join(s.dir, name)
	var size int64
	if st, err := os.Stat(path); err == nil {
		size = st.Size()
	}
	req := mountRequest(s.mount, path, size, &stubProbe{answer: true})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return srv.Decide(ctx, req)
}

func enforcingServer(b *policy.Bundle) (*Server, *loopDecider) {
	d := &loopDecider{loop: decision.New(bundleOf{b}, decision.Options{Enforce: true, DeviceID: "dev-1"})}
	return New(Options{Decider: d}), d
}

func TestLinuxReadOnlyRuleBlocksTheWriteAndAllowsTheRead(t *testing.T) {
	srv, d := enforcingServer(compileRules(t,
		policy.DeviceRule{Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceReadOnly},
	))
	s := plugIn(t, "4C530001", nil)

	write := s.open(t, srv, "customers-aadhaar.xlsx")
	if write.Decision != DecisionDeny || write.Reason != ReasonPolicyDeny {
		t.Fatalf("copy onto a read-only stick: decision %d reason %d, want deny by policy", write.Decision, write.Reason)
	}
	d.mu.Lock()
	told := d.last
	d.mu.Unlock()
	if !told.NotifyUser || !strings.Contains(told.Message, "read-only") || !strings.Contains(told.Message, "rule-a") {
		t.Errorf("the person is not told why: notify %v, message %q", told.NotifyUser, told.Message)
	}
	if told.Event.Destination.Serial != "4C530001" || told.Event.Destination.VID != "0781" {
		t.Errorf("the event does not say which device: %+v", told.Event.Destination)
	}

	if read := s.open(t, srv, "handbook.txt"); read.Decision != DecisionAllow {
		t.Errorf("opening an existing file on a read-only stick: decision %d, want allow", read.Decision)
	}
}

func TestLinuxBlockRuleBlocksReadsAndWrites(t *testing.T) {
	srv, _ := enforcingServer(compileRules(t,
		policy.DeviceRule{Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceBlock},
	))
	s := plugIn(t, "", nil)
	if r := s.open(t, srv, "new.txt"); r.Decision != DecisionDeny {
		t.Error("write to a blocked stick was allowed")
	}
	if r := s.open(t, srv, "handbook.txt"); r.Decision != DecisionDeny {
		t.Error("read from a blocked stick was allowed")
	}
}

func TestLinuxAllowedSerialIsExemptFromTheBlock(t *testing.T) {
	srv, _ := enforcingServer(compileRules(t,
		policy.DeviceRule{Match: policy.DeviceMatch{Kind: policy.DeviceMatchSerial, Serial: "ISSUED-01"}, Action: policy.DeviceAllow},
		policy.DeviceRule{Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceBlock},
	))
	if r := plugIn(t, "ISSUED-01", nil).open(t, srv, "report.pdf"); r.Decision != DecisionAllow {
		t.Error("the issued stick was blocked")
	}
	if r := plugIn(t, "SOMEONE-ELSES", nil).open(t, srv, "report.pdf"); r.Decision != DecisionDeny {
		t.Error("an unknown stick was allowed")
	}
}

func TestLinuxEncryptedOnlyRule(t *testing.T) {
	srv, _ := enforcingServer(compileRules(t,
		policy.DeviceRule{Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceEncryptedOnly},
	))
	yes, no := true, false
	if r := plugIn(t, "", &yes).open(t, srv, "new.txt"); r.Decision != DecisionAllow {
		t.Error("write to a LUKS stick was blocked")
	}
	if r := plugIn(t, "", &no).open(t, srv, "new.txt"); r.Decision != DecisionDeny {
		t.Error("write to a plain stick was allowed")
	}
	if r := plugIn(t, "", nil).open(t, srv, "new.txt"); r.Decision != DecisionDeny {
		t.Error("write to a stick of unknown encryption was allowed")
	}
	if r := plugIn(t, "", &no).open(t, srv, "handbook.txt"); r.Decision != DecisionAllow {
		t.Error("read from a plain stick was blocked")
	}
}

func TestMonitorModeRecordsTheDeviceRuleButBlocksNothing(t *testing.T) {
	b := compileRules(t, policy.DeviceRule{Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceBlock})
	d := &loopDecider{loop: decision.New(bundleOf{b}, decision.Options{Enforce: false})}
	srv := New(Options{Decider: d})
	if r := plugIn(t, "", nil).open(t, srv, "new.txt"); r.Decision != DecisionAllow {
		t.Error("monitor mode blocked")
	}
	if d.last.Verdict != policy.Block {
		t.Errorf("monitor mode did not record the block verdict: %q", d.last.Verdict)
	}
}
