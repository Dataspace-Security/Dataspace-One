package verdict

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// --- helpers ---------------------------------------------------------------

type fakeAnswer struct {
	fd    int32
	allow bool
}

// fakeIO records every response and close the Enforcer makes.
type fakeIO struct {
	mu      sync.Mutex
	answers []fakeAnswer
	closed  map[int32]int
	ch      chan fakeAnswer
}

func newFakeIO() *fakeIO {
	return &fakeIO{closed: map[int32]int{}, ch: make(chan fakeAnswer, 256)}
}

func (f *fakeIO) respond(fd int32, allow bool) error {
	f.mu.Lock()
	f.answers = append(f.answers, fakeAnswer{fd, allow})
	f.mu.Unlock()
	f.ch <- fakeAnswer{fd, allow}
	return nil
}

func (f *fakeIO) closeFD(fd int32) {
	f.mu.Lock()
	f.closed[fd]++
	f.mu.Unlock()
}

func (f *fakeIO) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.answers)
}

func (f *fakeIO) wait(t *testing.T, within time.Duration) fakeAnswer {
	t.Helper()
	select {
	case a := <-f.ch:
		return a
	case <-time.After(within):
		t.Fatalf("no answer within %s", within)
		return fakeAnswer{}
	}
}

type testDecider func(collector.Observation) (Result, error)

func (d testDecider) Evaluate(_ context.Context, o collector.Observation) (Result, error) {
	return d(o)
}

func quietLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func newTestServer(d Decider, budget time.Duration) *Server {
	return New(Options{Decider: d, Budget: budget, Log: quietLog()})
}

func testRequest() Request {
	return Request{
		ID: 1, PID: 77, Channel: collector.ChannelUSB, Operation: collector.OpRead,
		Path: "/media/usb/customers.csv", Size: 100, DestKind: "removable",
	}
}

func resolveOK(pid, fd int32) (Request, bool) { return testRequest(), true }

func permEv(fd, pid int32) permEvent { return permEvent{Mask: fanOpenPerm, FD: fd, PID: pid} }

func encodeEvent(mask uint64, fd, pid int32, version byte) []byte {
	b := make([]byte, fanotifyMetadataLen)
	binary.NativeEndian.PutUint32(b[0:4], fanotifyMetadataLen)
	b[4] = version
	binary.NativeEndian.PutUint16(b[6:8], fanotifyMetadataLen)
	binary.NativeEndian.PutUint64(b[8:16], mask)
	binary.NativeEndian.PutUint32(b[16:20], uint32(fd))
	binary.NativeEndian.PutUint32(b[20:24], uint32(pid))
	return b
}

// --- parsePermEvents -------------------------------------------------------

func TestParsePermEventsGood(t *testing.T) {
	buf := append(encodeEvent(fanOpenPerm, 5, 100, 3), encodeEvent(fanAccessPerm, 6, 101, 3)...)
	evs, err := parsePermEvents(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0] != (permEvent{fanOpenPerm, 5, 100}) || evs[1] != (permEvent{fanAccessPerm, 6, 101}) {
		t.Errorf("events = %+v", evs)
	}
}

func TestParsePermEventsToleratesOverflow(t *testing.T) {
	buf := append(encodeEvent(fanQOverflow, -1, 0, 3), encodeEvent(fanOpenPerm, 9, 1, 3)...)
	evs, err := parsePermEvents(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].FD != 9 {
		t.Errorf("events = %+v, want only the real event", evs)
	}
}

func TestParsePermEventsTruncated(t *testing.T) {
	good := encodeEvent(fanOpenPerm, 5, 100, 3)

	if _, err := parsePermEvents(good[:10]); !errors.Is(err, errFanotifyTruncated) {
		t.Errorf("short buffer: err = %v, want truncated", err)
	}

	// A complete event followed by a partial one: the first is still returned
	// so its fd can be answered and closed.
	evs, err := parsePermEvents(append(append([]byte{}, good...), good[:12]...))
	if !errors.Is(err, errFanotifyTruncated) || len(evs) != 1 {
		t.Errorf("got %d events, err = %v; want 1 event and truncated", len(evs), err)
	}

	// event_len claiming more bytes than exist.
	bad := encodeEvent(fanOpenPerm, 5, 100, 3)
	binary.NativeEndian.PutUint32(bad[0:4], 4096)
	if _, err := parsePermEvents(bad); !errors.Is(err, errFanotifyTruncated) {
		t.Errorf("oversized event_len: err = %v, want truncated", err)
	}
}

func TestParsePermEventsBadVersion(t *testing.T) {
	if _, err := parsePermEvents(encodeEvent(fanOpenPerm, 5, 100, 2)); !errors.Is(err, errFanotifyVersion) {
		t.Errorf("err = %v, want version error", err)
	}
}

// --- responder -------------------------------------------------------------

func TestResponderAnswersExactlyOnceUnderRace(t *testing.T) {
	for i := 0; i < 200; i++ {
		fio := newFakeIO()
		r := newPermResponder(fio, 7)
		var wins atomic.Int32
		var wg sync.WaitGroup
		for _, allow := range []bool{true, false, true, false} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if r.answer(allow) {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 || fio.count() != 1 || fio.closed[7] != 1 {
			t.Fatalf("wins=%d responses=%d closes=%d, want exactly one of each", wins.Load(), fio.count(), fio.closed[7])
		}
	}
}

// --- Enforcer --------------------------------------------------------------

func newTestEnforcer(srv *Server, resolve func(pid, fd int32) (Request, bool), hard time.Duration, ctx context.Context) *Enforcer {
	return NewEnforcer(EnforcerOptions{
		Server: srv, Log: quietLog(), Ctx: ctx, HardDeadline: hard, OwnPID: 4000, Resolve: resolve,
	})
}

func TestHardDeadlineAllowsEvenIfDeciderBlocksForever(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := newTestServer(testDecider(func(collector.Observation) (Result, error) {
		<-ctx.Done()
		return Result{Verdict: policy.Block, Applied: true}, nil
	}), 30*time.Second)
	fio := newFakeIO()
	e := newTestEnforcer(srv, resolveOK, 50*time.Millisecond, ctx)

	start := time.Now()
	e.handle(permEv(10, 1), fio)
	got := fio.wait(t, 2*time.Second)
	if !got.allow || got.fd != 10 {
		t.Errorf("answer = %+v, want allow for fd 10", got)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("answered after %s, want about the 50ms hard deadline", elapsed)
	}
	// The watchdog answers first and counts after, and only when its answer
	// was the one that went out, so the counter can trail the answer the test
	// just received. Wait for it briefly rather than reading it at that
	// instant: a slow runner saw 0 here and then 1 in the failure message.
	var timeouts int64
	for deadline := time.Now().Add(time.Second); ; time.Sleep(5 * time.Millisecond) {
		if timeouts = srv.Stats().Timeouts; timeouts >= 1 || time.Now().After(deadline) {
			break
		}
	}
	if timeouts != 1 {
		t.Errorf("timeouts = %d, want 1", timeouts)
	}
}

func TestPanicAnswersAllow(t *testing.T) {
	srv := newTestServer(testDecider(func(collector.Observation) (Result, error) {
		return Result{Verdict: policy.Block, Applied: true}, nil
	}), time.Second)
	fio := newFakeIO()
	e := newTestEnforcer(srv, func(int32, int32) (Request, bool) { panic("resolve exploded") },
		time.Second, context.Background())

	e.handle(permEv(11, 1), fio)
	if got := fio.wait(t, 2*time.Second); !got.allow {
		t.Error("a panic in the decision path must answer allow")
	}
	if srv.Stats().Panics != 1 {
		t.Errorf("panics = %d, want 1", srv.Stats().Panics)
	}
}

func TestUnresolvedPathAnswersAllow(t *testing.T) {
	srv := newTestServer(testDecider(func(collector.Observation) (Result, error) {
		t.Error("decider must not run when the path cannot be resolved")
		return Result{}, nil
	}), time.Second)
	fio := newFakeIO()
	e := newTestEnforcer(srv, func(int32, int32) (Request, bool) { return Request{}, false },
		time.Second, context.Background())

	e.handle(permEv(12, 1), fio)
	if got := fio.wait(t, 2*time.Second); !got.allow {
		t.Error("an unresolvable path must answer allow")
	}
}

func TestOwnPIDAnswersAllowWithoutDeciding(t *testing.T) {
	var calls atomic.Int32
	srv := newTestServer(testDecider(func(collector.Observation) (Result, error) {
		calls.Add(1)
		return Result{Verdict: policy.Block, Applied: true}, nil
	}), time.Second)
	fio := newFakeIO()
	e := newTestEnforcer(srv, resolveOK, time.Second, context.Background())

	e.handle(permEv(13, 4000), fio) // OwnPID
	if got := fio.wait(t, time.Second); !got.allow {
		t.Error("own-pid events must be allowed")
	}
	if calls.Load() != 0 {
		t.Errorf("decider called %d times for our own pid, want 0", calls.Load())
	}
}

func TestOverloadAnswersAllowImmediately(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var occupied sync.WaitGroup
	occupied.Add(MaxInFlight)

	srv := newTestServer(testDecider(func(collector.Observation) (Result, error) {
		return Result{Verdict: policy.Block, Applied: true}, nil
	}), time.Second)
	fio := newFakeIO()
	e := newTestEnforcer(srv, func(int32, int32) (Request, bool) {
		occupied.Done()
		<-release
		return testRequest(), true
	}, 4*time.Second, context.Background())

	for i := 0; i < MaxInFlight; i++ {
		e.handle(permEv(int32(100+i), int32(1+i)), fio)
	}
	occupied.Wait()

	e.handle(permEv(999, 2), fio)
	got := fio.wait(t, time.Second)
	if !got.allow || got.fd != 999 {
		t.Errorf("answer = %+v, want immediate allow for the overflow event", got)
	}
	if srv.Stats().Overloaded != 1 {
		t.Errorf("overloaded = %d, want 1", srv.Stats().Overloaded)
	}
}

func TestDenyOnlyWhenDecideDenies(t *testing.T) {
	cases := []struct {
		name string
		res  Result
		err  error
		want bool // allow
	}{
		{"block applied", Result{Verdict: policy.Block, Applied: true}, nil, false},
		{"quarantine applied", Result{Verdict: policy.Quarantine, Applied: true}, nil, false},
		{"block monitor mode", Result{Verdict: policy.Block}, nil, true},
		{"suppressed", Result{Verdict: policy.Block, Suppressed: true}, nil, true},
		{"warn", Result{Verdict: policy.Warn, Applied: true}, nil, true},
		{"decider error", Result{}, errors.New("no policy"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(testDecider(func(collector.Observation) (Result, error) {
				return tc.res, tc.err
			}), time.Second)
			fio := newFakeIO()
			e := newTestEnforcer(srv, resolveOK, time.Second, context.Background())
			e.handle(permEv(20, 1), fio)
			if got := fio.wait(t, 2*time.Second); got.allow != tc.want {
				t.Errorf("allow = %v, want %v", got.allow, tc.want)
			}
		})
	}
}

func TestFailClosedBudgetExpiryDeniesThroughEnforcer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := New(Options{
		Decider: testDecider(func(collector.Observation) (Result, error) {
			<-ctx.Done()
			return Result{}, nil
		}),
		Budget: 30 * time.Millisecond, Log: quietLog(),
		FailClosed: func(Request) bool { return true },
	})
	fio := newFakeIO()
	e := newTestEnforcer(srv, resolveOK, 4*time.Second, ctx)
	e.handle(permEv(21, 1), fio)
	if got := fio.wait(t, 2*time.Second); got.allow {
		t.Error("budget expiry under a fail-closed policy should deny")
	}
}

func TestNonPermissionEventIsOnlyClosed(t *testing.T) {
	srv := newTestServer(testDecider(func(collector.Observation) (Result, error) { return Result{}, nil }), time.Second)
	fio := newFakeIO()
	e := newTestEnforcer(srv, resolveOK, time.Second, context.Background())
	e.handle(permEvent{Mask: 0x20, FD: 30, PID: 1}, fio) // FAN_OPEN notification
	if fio.count() != 0 || fio.closed[30] != 1 {
		t.Errorf("responses=%d closes=%d, want no response and one close", fio.count(), fio.closed[30])
	}
}

func TestNewEnforcerClampsHardDeadline(t *testing.T) {
	e := NewEnforcer(EnforcerOptions{Server: newTestServer(nil, time.Second), HardDeadline: 10 * time.Second})
	if e.opt.HardDeadline >= ShimDeadline {
		t.Errorf("HardDeadline = %s, must stay below ShimDeadline %s", e.opt.HardDeadline, ShimDeadline)
	}
	d := NewEnforcer(EnforcerOptions{Server: newTestServer(nil, time.Second)})
	if d.opt.HardDeadline != ShimDeadline-500*time.Millisecond {
		t.Errorf("default HardDeadline = %s", d.opt.HardDeadline)
	}
}

// --- Mounts ----------------------------------------------------------------

const sampleMountInfo = `22 28 0:21 / /sys rw,nosuid shared:7 - sysfs sysfs rw
36 35 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 36 8:17 / /media/priya/USB\040STICK rw,nosuid master:2 - vfat /dev/sdb1 rw
41 36 0:50 / /mnt/share rw,relatime shared:9 - nfs4 files:/export rw
42 36 0:51 / /mnt/smb rw,relatime - cifs //srv/data rw
garbage line
`

func TestParseMountInfo(t *testing.T) {
	ms := parseMountInfo(strings.NewReader(sampleMountInfo))
	if len(ms) != 5 {
		t.Fatalf("parsed %d mounts, want 5: %+v", len(ms), ms)
	}
	usb := ms[2]
	if usb.Point != "/media/priya/USB STICK" || usb.FSType != "vfat" || usb.Source != "/dev/sdb1" {
		t.Errorf("usb mount = %+v", usb)
	}
	// The fields opForMount keys off: the device major:minor and the
	// mount-options string, both verbatim from the mountinfo line.
	if usb.Dev != "8:17" || usb.Flags != "rw,nosuid" {
		t.Errorf("usb mount dev/flags = %q/%q, want 8:17 and rw,nosuid", usb.Dev, usb.Flags)
	}
	root := ms[1]
	if root.Dev != "8:1" || root.Flags != "rw,relatime" {
		t.Errorf("root mount dev/flags = %q/%q, want 8:1 and rw,relatime", root.Dev, root.Flags)
	}
}

func TestClassifyMount(t *testing.T) {
	removable := func(dev string) bool { return dev == "/dev/sdb1" }
	tests := []struct {
		name         string
		m            mountPoint
		wantChannel  string
		wantDestKind string
		wantOK       bool
	}{
		{"nfs", mountPoint{Point: "/mnt/a", FSType: "nfs", Source: "srv:/x"}, collector.ChannelNetworkShare, "share", true},
		{"nfs4", mountPoint{Point: "/mnt/a", FSType: "nfs4", Source: "srv:/x"}, collector.ChannelNetworkShare, "share", true},
		{"cifs", mountPoint{Point: "/mnt/a", FSType: "cifs", Source: "//srv/x"}, collector.ChannelNetworkShare, "share", true},
		{"smb3", mountPoint{Point: "/mnt/a", FSType: "smb3", Source: "//srv/x"}, collector.ChannelNetworkShare, "share", true},
		{"removable disk", mountPoint{Point: "/media/u", FSType: "vfat", Source: "/dev/sdb1"}, collector.ChannelUSB, "removable", true},
		{"fixed disk", mountPoint{Point: "/", FSType: "ext4", Source: "/dev/sda1"}, "", "", false},
		{"tmpfs", mountPoint{Point: "/run", FSType: "tmpfs", Source: "tmpfs"}, "", "", false},
		{"removable-looking non-device source", mountPoint{Point: "/x", FSType: "vfat", Source: "sdb1"}, "", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ch, kind, ok := classifyMount(tc.m, removable)
			if ch != tc.wantChannel || kind != tc.wantDestKind || ok != tc.wantOK {
				t.Errorf("got (%q, %q, %v), want (%q, %q, %v)", ch, kind, ok, tc.wantChannel, tc.wantDestKind, tc.wantOK)
			}
		})
	}
	if _, _, ok := classifyMount(mountPoint{Point: "/media/u", FSType: "vfat", Source: "/dev/sdb1"}, nil); ok {
		t.Error("a nil removable probe must never classify a block device as removable")
	}
}

func TestLookupMountPrefersLongestPoint(t *testing.T) {
	mounts := []markedMount{
		{mountPoint: mountPoint{Point: "/mnt", FSType: "nfs", Source: "a"}, Channel: collector.ChannelNetworkShare, DestKind: "share"},
		{mountPoint: mountPoint{Point: "/mnt/usb", FSType: "vfat", Source: "/dev/sdb1"}, Channel: collector.ChannelUSB, DestKind: "removable"},
	}
	if m, ok := lookupMount("/mnt/usb/file.csv", mounts); !ok || m.Channel != collector.ChannelUSB {
		t.Errorf("nested mount not preferred: %+v ok=%v", m, ok)
	}
	if m, ok := lookupMount("/mnt/other/file.csv", mounts); !ok || m.Channel != collector.ChannelNetworkShare {
		t.Errorf("parent mount not found: %+v ok=%v", m, ok)
	}
	if _, ok := lookupMount("/mntx/file.csv", mounts); ok {
		t.Error("/mntx must not match the /mnt mount")
	}
	if _, ok := lookupMount("/home/a", mounts); ok {
		t.Error("unrelated path matched a mount")
	}
}
