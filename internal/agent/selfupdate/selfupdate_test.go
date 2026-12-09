package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

var quiet = slog.New(slog.DiscardHandler)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type signer struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{pub, priv}
}

func (s signer) offer(t *testing.T, version string, rollback bool, files map[string]string) protocol.AgentUpdate {
	t.Helper()
	return s.offerSeq(t, version, rollback, 0, files)
}

// offerSeq signs an offer carrying the control plane's sequence number.
func (s signer) offerSeq(t *testing.T, version string, rollback bool, seq int64, files map[string]string) protocol.AgentUpdate {
	t.Helper()
	d, err := json.Marshal(protocol.AgentUpdateDescriptor{
		Purpose: protocol.AgentUpdatePurpose, TenantID: "t", Version: version,
		Rollback: rollback, Seq: seq, IssuedAt: time.Now().UTC(), Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	return protocol.AgentUpdate{Version: version, Rollback: rollback, Descriptor: d,
		Signature: ed25519.Sign(s.priv, d)}
}

// --- Verify ----------------------------------------------------------------

func TestVerifyOfferAcceptsASignedOfferAndPicksThisPlatform(t *testing.T) {
	s := newSigner(t)
	files := map[string]string{"dssone-agent-linux-amd64": strings.Repeat("ab", 32),
		"dssone-agent-windows-amd64.exe": strings.Repeat("cd", 32)}
	o, err := VerifyOffer(s.offer(t, "1.2.0", false, files), s.pub, "dssone-agent-windows-amd64.exe")
	if err != nil {
		t.Fatal(err)
	}
	if o.Version != "1.2.0" || o.SHA256 != strings.Repeat("cd", 32) || o.Rollback {
		t.Errorf("offer = %+v", o)
	}
	o, err = VerifyOffer(s.offer(t, "1.2.0", false, files), s.pub, "dssone-agent-darwin-arm64")
	if err != nil || o.SHA256 != "" {
		t.Errorf("a platform the release lacks: %+v, %v", o, err)
	}
}

func TestVerifyOfferRefusesAnythingNotSignedAsAnAgentUpdate(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	good := s.offer(t, "1.2.0", false, map[string]string{"dssone-agent-linux-amd64": strings.Repeat("ab", 32)})

	cases := map[string]func() (protocol.AgentUpdate, ed25519.PublicKey){
		"another key": func() (protocol.AgentUpdate, ed25519.PublicKey) { return good, other.pub },
		"no key":      func() (protocol.AgentUpdate, ed25519.PublicKey) { return good, nil },
		"tampered descriptor": func() (protocol.AgentUpdate, ed25519.PublicKey) {
			u := good
			u.Descriptor = bytes.Replace(u.Descriptor, []byte("1.2.0"), []byte("9.9.9"), 1)
			return u, s.pub
		},
		"unsigned version differs": func() (protocol.AgentUpdate, ed25519.PublicKey) {
			u := good
			u.Version = "9.9.9"
			return u, s.pub
		},
		"rollback flag added in transit": func() (protocol.AgentUpdate, ed25519.PublicKey) {
			u := good
			u.Rollback = true
			return u, s.pub
		},
		"a signed policy, not an update": func() (protocol.AgentUpdate, ed25519.PublicKey) {
			d := []byte(`{"purpose":"policy","version":"1.2.0"}`)
			return protocol.AgentUpdate{Version: "1.2.0", Descriptor: d, Signature: ed25519.Sign(s.priv, d)}, s.pub
		},
	}
	for name, mk := range cases {
		u, key := mk()
		if _, err := VerifyOffer(u, key, "dssone-agent-linux-amd64"); !errors.Is(err, ErrBadOffer) {
			t.Errorf("%s: err = %v, want ErrBadOffer", name, err)
		}
	}
}

// --- Decide ----------------------------------------------------------------

func TestDecide(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	ok := Env{Running: "1.1.0", Supervised: true}
	for _, c := range []struct {
		name  string
		offer Offer
		env   Env
		want  Action
	}{
		{"newer version", Offer{Version: "1.2.0", SHA256: sha}, ok, Download},
		{"same version", Offer{Version: "1.1.0", SHA256: sha}, ok, Nothing},
		{"unordered commit builds", Offer{Version: "0.0.0-bbb", SHA256: sha},
			Env{Running: "0.0.0-aaa", Supervised: true}, Download},
		{"older, not a rollback", Offer{Version: "1.0.0", SHA256: sha}, ok, Refuse},
		{"older, as a rollback", Offer{Version: "1.0.0", Rollback: true, SHA256: sha}, ok, Download},
		{"per-user install", Offer{Version: "1.2.0", SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, UserMode: true}, Refuse},
		{"insecure agent", Offer{Version: "1.2.0", SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, Insecure: true}, Refuse},
		{"run by hand", Offer{Version: "1.2.0", SHA256: sha}, Env{Running: "1.1.0"}, Refuse},
		{"unit keeps the install directory read-only", Offer{Version: "1.2.0", SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, ReadOnlyDir: "/usr/local/bin"}, Refuse},
		{"deb or rpm install", Offer{Version: "1.2.0", SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, PackageManaged: true}, Managed},
		{"deb or rpm install, rolled back", Offer{Version: "1.0.0", Rollback: true, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, PackageManaged: true, HavePrevious: true,
				State: State{Phase: phaseDone, Previous: "1.0.0"}}, Managed},
		{"deb or rpm install, already on it", Offer{Version: "1.1.0", SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, PackageManaged: true}, Nothing},
		{"still confirming the last one", Offer{Version: "1.3.0", SHA256: sha},
			Env{Running: "1.2.0", Supervised: true, State: State{Phase: phasePending, Target: "1.2.0"}}, Nothing},
		{"no binary for this platform", Offer{Version: "1.2.0"}, ok, Unavailable},
		{"already failed here", Offer{Version: "1.2.0", SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, State: State{Abandoned: []string{"1.2.0@" + sha}}}, Nothing},
		{"rollback to the binary kept on disk", Offer{Version: "1.0.0", Rollback: true},
			Env{Running: "1.1.0", Supervised: true, HavePrevious: true,
				State: State{Phase: phaseDone, Previous: "1.0.0"}}, RestorePrevious},
		{"rollback, kept binary has other bytes", Offer{Version: "1.0.0", Rollback: true, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, HavePrevious: true,
				State: State{Phase: phaseDone, Previous: "1.0.0", PreviousSHA256: strings.Repeat("ff", 32)}}, Download},
		{"rollback, nothing kept and nothing served", Offer{Version: "1.0.0", Rollback: true},
			Env{Running: "1.1.0", Supervised: true}, Unavailable},
		{"next in sequence", Offer{Version: "1.2.0", Seq: 8, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, State: State{HighestSeq: 7}}, Download},
		{"rollback, next in sequence", Offer{Version: "1.0.0", Rollback: true, Seq: 8, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, State: State{HighestSeq: 7}}, Download},
		{"rollback, out of order", Offer{Version: "1.0.0", Rollback: true, Seq: 6, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, State: State{HighestSeq: 7}}, Refuse},
		{"update, out of order", Offer{Version: "1.2.0", Seq: 6, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, State: State{HighestSeq: 7}}, Refuse},
		{"unsequenced after a sequenced one", Offer{Version: "1.0.0", Rollback: true, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, State: State{HighestSeq: 7}}, Refuse},
		{"the offer last acted on, again", Offer{Version: "1.2.0", Seq: 7, SHA256: sha},
			Env{Running: "1.1.0", Supervised: true, State: State{HighestSeq: 7}}, Nothing},
	} {
		if got := Decide(c.offer, c.env); got.Action != c.want {
			t.Errorf("%s: action = %v (%s), want %v", c.name, got.Action, got.Reason, c.want)
		}
	}
}

// --- Swap ------------------------------------------------------------------

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallAndRestoreBothWays(t *testing.T) {
	for _, aside := range []bool{false, true} {
		dir := t.TempDir()
		p := Paths{Exe: filepath.Join(dir, "dssone-agent")}
		writeFile(t, p.Exe, "old")
		writeFile(t, p.Staged(), "new")

		if err := Install(p.Exe, p.Staged(), p.Previous(), aside); err != nil {
			t.Fatalf("aside=%v install: %v", aside, err)
		}
		if got := readFile(t, p.Exe); got != "new" {
			t.Errorf("aside=%v: exe = %q after install", aside, got)
		}
		if got := readFile(t, p.Previous()); got != "old" {
			t.Errorf("aside=%v: previous = %q", aside, got)
		}
		if _, err := os.Stat(p.Staged()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("aside=%v: staged file left behind", aside)
		}

		if err := Restore(p.Exe, p.Previous(), p.Failed(), aside); err != nil {
			t.Fatalf("aside=%v restore: %v", aside, err)
		}
		if got := readFile(t, p.Exe); got != "old" {
			t.Errorf("aside=%v: exe = %q after restore", aside, got)
		}
		if got := readFile(t, p.Failed()); got != "new" {
			t.Errorf("aside=%v: the failing binary was not kept: %q", aside, got)
		}
	}
}

func TestWindowsInstallPutsTheOldBinaryBackWhenTheNewOneCannotTakeItsPlace(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Exe: filepath.Join(dir, "dssone-agent.exe")}
	writeFile(t, p.Exe, "old")
	writeFile(t, p.Staged(), "new")
	orig := renamePath
	t.Cleanup(func() { renamePath = orig })
	renamePath = func(old, newName string) error {
		if old == p.Staged() && newName == p.Exe {
			return errors.New("disk full")
		}
		return os.Rename(old, newName)
	}
	err := Install(p.Exe, p.Staged(), p.Previous(), true)
	if err == nil {
		t.Fatal("install reported success after the new binary could not take the service path")
	}
	if got := readFile(t, p.Exe); got != "old" {
		t.Fatalf("service path = %q, want the previous binary still there", got)
	}
	if got := readFile(t, p.Staged()); got != "new" {
		t.Fatalf("staged = %q, want the new binary left beside the service", got)
	}
}

func TestInstallLeavesTheRunningBinaryWhenThereIsNothingStaged(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Exe: filepath.Join(dir, "dssone-agent")}
	writeFile(t, p.Exe, "old")
	for _, aside := range []bool{false, true} {
		if err := Install(p.Exe, p.Staged(), p.Previous(), aside); err == nil {
			t.Errorf("aside=%v: install with nothing staged succeeded", aside)
		}
		if got := readFile(t, p.Exe); got != "old" {
			t.Errorf("aside=%v: exe = %q", aside, got)
		}
	}
	if err := Restore(p.Exe, p.Previous(), p.Failed(), false); err == nil {
		t.Error("restore with nothing kept succeeded")
	}
}

// Windows isolation's WFP permit names the agent by its executable's path, so
// an update and a rollback must leave the service running from the same path.
func TestUpdatesAndRollbacksKeepTheAgentAtOnePath(t *testing.T) {
	for _, aside := range []bool{false, true} {
		dir := t.TempDir()
		p := Paths{Exe: filepath.Join(dir, "dssone-agent.exe")}
		if err := p.InPlace(); err != nil {
			t.Fatal(err)
		}
		writeFile(t, p.Exe, "v1")
		writeFile(t, p.Staged(), "v2")
		if err := Install(p.Exe, p.Staged(), p.Previous(), aside); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, p.Exe); got != "v2" {
			t.Errorf("aside=%v: the update is not at the service's path: %q", aside, got)
		}
		if err := Restore(p.Exe, p.Previous(), p.Failed(), aside); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, p.Exe); got != "v1" {
			t.Errorf("aside=%v: the rollback is not at the service's path: %q", aside, got)
		}
	}
	if err := (Paths{}).InPlace(); err == nil {
		t.Error("an unknown executable passed InPlace")
	}
}

func TestStagedNameKeepsTheWindowsExtensionLast(t *testing.T) {
	if got := (Paths{Exe: `C:\Program Files\Dataspace One\dssone-agent.exe`}).Staged(); got != `C:\Program Files\Dataspace One\dssone-agent.new.exe` {
		t.Errorf("staged = %q", got)
	}
	if got := (Paths{Exe: "/usr/local/bin/dssone-agent"}).Staged(); got != "/usr/local/bin/dssone-agent.new" {
		t.Errorf("staged = %q", got)
	}
}

// --- Start counting and fallback --------------------------------------------

func TestOnStartCountsThenRestoresAndAbandons(t *testing.T) {
	data, bin := t.TempDir(), t.TempDir()
	p := Paths{Exe: filepath.Join(bin, "dssone-agent")}
	writeFile(t, p.Exe, "new")
	writeFile(t, p.Previous(), "old")
	if err := SaveState(data, State{Phase: phasePending, Target: "1.2.0", TargetSHA256: "aa", Previous: "1.1.0"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 1; i <= MaxStarts; i++ {
		res, err := OnStart(data, p.Exe, "1.2.0", false, now, quiet)
		if err != nil || res != StartNormal {
			t.Fatalf("start %d: %v, %v", i, res, err)
		}
		st, _ := LoadState(data)
		if st.Starts != i || st.Status.State != protocol.UpdateConfirming {
			t.Fatalf("start %d: state %+v", i, st)
		}
	}
	res, err := OnStart(data, p.Exe, "1.2.0", false, now, quiet)
	if err != nil || res != StartRestored {
		t.Fatalf("start %d: %v, %v; want the previous binary restored", MaxStarts+1, res, err)
	}
	if got := readFile(t, p.Exe); got != "old" {
		t.Errorf("exe = %q after the fallback", got)
	}
	st, _ := LoadState(data)
	if st.Phase != phaseFailed || st.Status.State != protocol.UpdateFailed || !st.abandoned("1.2.0", "aa") {
		t.Errorf("state after fallback = %+v", st)
	}
	if !strings.Contains(st.Status.Detail, "did not stay up") {
		t.Errorf("detail = %q", st.Status.Detail)
	}

	// The restored binary starts normally and leaves it be.
	if res, err := OnStart(data, p.Exe, "1.1.0", false, now, quiet); err != nil || res != StartNormal {
		t.Errorf("restored binary's start: %v, %v", res, err)
	}
}

func TestOnStartForgetsAPendingUpdateWhenAnotherVersionStarts(t *testing.T) {
	data := t.TempDir()
	_ = SaveState(data, State{Phase: phasePending, Target: "1.2.0", Previous: "1.1.0",
		Status: protocol.AgentUpdateStatus{State: protocol.UpdateRestarting}})
	if res, err := OnStart(data, "/nonexistent", "1.3.0", false, time.Now(), quiet); err != nil || res != StartNormal {
		t.Fatalf("%v, %v", res, err)
	}
	st, _ := LoadState(data)
	if st.Phase != phaseNone || st.Status.State != "" {
		t.Errorf("state = %+v", st)
	}
}

// --- The updater, end to end on temp directories ---------------------------

type fakeServer struct {
	files map[string][]byte // version/file -> bytes
	calls int
}

func (f *fakeServer) download(_ context.Context, version, file string) (io.ReadCloser, error) {
	f.calls++
	b, ok := f.files[version+"/"+file]
	if !ok {
		return nil, errors.New("404")
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type rig struct {
	t         *testing.T
	data      string
	paths     Paths
	srv       *fakeServer
	signer    signer
	restarted int
	now       time.Time
}

const file = "dssone-agent-linux-amd64"

func newRig(t *testing.T) *rig {
	r := &rig{t: t, data: t.TempDir(), srv: &fakeServer{files: map[string][]byte{}},
		signer: newSigner(t), now: time.Now()}
	r.paths = Paths{Exe: filepath.Join(t.TempDir(), "dssone-agent")}
	writeFile(t, r.paths.Exe, "binary 1.1.0")
	return r
}

func (r *rig) updater(running string, mod func(*Options)) *Updater {
	r.t.Helper()
	aside := false
	opt := Options{
		DataDir: r.data, Exe: r.paths.Exe, Running: running, GOOS: "linux", GOARCH: "amd64",
		Key: r.signer.pub, Supervised: true, RenameAside: &aside,
		Download: r.srv.download,
		CheckBinary: func(_ context.Context, path, version string, _ bool) error {
			if got := readFile(r.t, path); got != "binary "+version {
				return errors.New("the new binary says it is something else")
			}
			return nil
		},
		Restart: func() { r.restarted++ },
		Log:     quiet,
		Now:     func() time.Time { return r.now },
	}
	if mod != nil {
		mod(&opt)
	}
	u, err := New(opt)
	if err != nil {
		r.t.Fatal(err)
	}
	return u
}

func (r *rig) publish(version string) protocol.AgentUpdate {
	body := []byte("binary " + version)
	r.srv.files[version+"/"+file] = body
	return r.signer.offer(r.t, version, false, map[string]string{file: sum(body)})
}

func TestUpdaterTakesANewVersionAndConfirmsIt(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")

	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if r.restarted != 1 {
		t.Fatalf("restart called %d times", r.restarted)
	}
	if got := readFile(t, r.paths.Exe); got != "binary 1.2.0" {
		t.Errorf("exe = %q", got)
	}
	if got := readFile(t, r.paths.Previous()); got != "binary 1.1.0" {
		t.Errorf("previous = %q", got)
	}
	if s := u.Status(); s == nil || s.State != protocol.UpdateRestarting || s.Target != "1.2.0" {
		t.Errorf("status before restart = %+v", s)
	}
	if entries, _ := os.ReadDir(Dir(r.data)); len(entries) != 1 {
		t.Errorf("downloads left in the data dir: %v", entries)
	}

	// The service manager starts the new binary.
	if res, err := OnStart(r.data, r.paths.Exe, "1.2.0", false, r.now, quiet); err != nil || res != StartNormal {
		t.Fatalf("start: %v, %v", res, err)
	}
	u = r.updater("1.2.0", nil)
	if s := u.Status(); s.State != protocol.UpdateConfirming {
		t.Errorf("status after start = %+v", s)
	}
	// Offered again before it is confirmed: nothing happens.
	if err := u.Handle(context.Background(), offer); err != nil || r.restarted != 1 {
		t.Errorf("re-offer: %v, restarted %d", err, r.restarted)
	}
	u.CheckedIn()
	if s := u.Status(); s.State != protocol.UpdateConfirming {
		t.Errorf("confirmed before ConfirmAfter: %+v", s)
	}
	r.now = r.now.Add(ConfirmAfter)
	u.CheckedIn()
	if s := u.Status(); s.State != protocol.UpdateUpdated || s.Previous != "1.1.0" {
		t.Errorf("status after confirm = %+v", s)
	}
}

func TestUpdaterRefusesAWrongDownloadAndRetriesLater(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")
	r.srv.files["1.2.0/"+file] = []byte("something else")

	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), offer); err == nil {
		t.Fatal("a download that does not match the signed hash was accepted")
	}
	if r.restarted != 0 || readFile(t, r.paths.Exe) != "binary 1.1.0" {
		t.Fatal("the running binary was touched")
	}
	if s := u.Status(); s.State != protocol.UpdateFailed || !strings.Contains(s.Detail, "SHA-256") {
		t.Errorf("status = %+v", s)
	}
	if _, err := os.Stat(r.paths.Staged()); !errors.Is(err, os.ErrNotExist) {
		t.Error("an unverified binary was staged beside the executable")
	}

	calls := r.srv.calls
	_ = u.Handle(context.Background(), offer)
	if r.srv.calls != calls {
		t.Error("a failed offer was retried at once instead of after a pause")
	}
	r.srv.files["1.2.0/"+file] = []byte("binary 1.2.0")
	r.now = r.now.Add(retryAfterFailure)
	if err := u.Handle(context.Background(), offer); err != nil || r.restarted != 1 {
		t.Errorf("retry after the pause: %v, restarted %d", err, r.restarted)
	}
}

func TestUpdaterRefusesABinaryThatSaysAnotherVersion(t *testing.T) {
	r := newRig(t)
	body := []byte("binary 0.9.0")
	r.srv.files["1.2.0/"+file] = body
	offer := r.signer.offer(t, "1.2.0", false, map[string]string{file: sum(body)})

	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), offer); err == nil || r.restarted != 0 {
		t.Fatalf("err %v, restarted %d", err, r.restarted)
	}
	if _, err := os.Stat(r.paths.Staged()); !errors.Is(err, os.ErrNotExist) {
		t.Error("the rejected binary was left staged")
	}
}

func TestUpdaterRefusalsAreReportedAndTouchNothing(t *testing.T) {
	for name, mod := range map[string]func(*Options){
		"per-user":     func(o *Options) { o.UserMode = true },
		"insecure":     func(o *Options) { o.Insecure = true },
		"unsupervised": func(o *Options) { o.Supervised = false },
		// An install from before the unit listed the agent's directory in
		// ReadWritePaths=: the swap would fail on every offer.
		"read-only install dir": func(o *Options) { o.ReadOnlyDir = func(string) bool { return true } },
	} {
		r := newRig(t)
		offer := r.publish("1.2.0")
		u := r.updater("1.1.0", mod)
		if err := u.Handle(context.Background(), offer); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if s := u.Status(); s == nil || s.State != protocol.UpdateRefused {
			t.Errorf("%s: status = %+v", name, s)
		}
		if r.srv.calls != 0 || r.restarted != 0 {
			t.Errorf("%s: downloaded %d, restarted %d", name, r.srv.calls, r.restarted)
		}
	}
}

// A deb or rpm install says it is updated by its package manager and never
// downloads or touches the binary: the unit's ProtectSystem=strict would
// refuse the swap, and a failure reported from every such device would halt
// a rollout that is healthy everywhere else.
func TestUpdaterLeavesAPackageInstallToItsPackageManager(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")
	u := r.updater("1.1.0", func(o *Options) { o.PackageManaged = true })
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	s := u.Status()
	if s == nil || s.State != protocol.UpdateManaged || s.Target != "1.2.0" {
		t.Fatalf("status = %+v, want managed for 1.2.0", s)
	}
	if !strings.Contains(s.Detail, "package manager") {
		t.Errorf("detail = %q, want it to say the package manager updates it", s.Detail)
	}
	if r.srv.calls != 0 || r.restarted != 0 {
		t.Errorf("downloaded %d, restarted %d", r.srv.calls, r.restarted)
	}
	if got := readFile(t, r.paths.Exe); got != "binary 1.1.0" {
		t.Errorf("the packaged binary was changed: %q", got)
	}
	if _, err := os.Stat(r.paths.Staged()); !errors.Is(err, os.ErrNotExist) {
		t.Error("something was staged beside the packaged binary")
	}
}

// The read-only refusal says what to do about it, and is not reported for a
// package install, which is managed whatever its directory looks like.
func TestUpdaterSaysHowToFixAReadOnlyInstallDirectory(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")
	u := r.updater("1.1.0", func(o *Options) { o.ReadOnlyDir = func(string) bool { return true } })
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if s := u.Status(); s == nil || !strings.Contains(s.Detail, "dssone-agent install") {
		t.Fatalf("status = %+v, want the fix named", s)
	}

	r = newRig(t)
	offer = r.publish("1.2.0")
	u = r.updater("1.1.0", func(o *Options) {
		o.PackageManaged = true
		o.ReadOnlyDir = func(string) bool { return true }
	})
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if s := u.Status(); s == nil || s.State != protocol.UpdateManaged {
		t.Fatalf("package install: status = %+v, want managed", s)
	}
}

func TestInManagedDir(t *testing.T) {
	for exe, want := range map[string]bool{
		"/usr/bin/dssone-agent":        true,
		"/usr/sbin/dssone-agent":       true,
		"/usr/bin/../bin/dssone-agent": true,
		"/usr/local/bin/dssone-agent":  false,
		"/opt/dssone/dssone-agent":     false,
	} {
		if got := InManagedDir(exe); got != want {
			t.Errorf("InManagedDir(%q) = %v, want %v", exe, got, want)
		}
	}
}

func TestPackageManaged(t *testing.T) {
	info := t.TempDir()
	saved := dpkgInfoDir
	dpkgInfoDir = info
	t.Cleanup(func() { dpkgInfoDir = saved })

	for _, c := range []struct {
		goos, exe string
		want      bool
	}{
		{"linux", "/usr/bin/dssone-agent", true},
		{"linux", "/usr/sbin/dssone-agent", true},
		{"linux", "/usr/bin/../bin/dssone-agent", true},
		{"linux", "/usr/local/bin/dssone-agent", false},
		{"linux", "/opt/dssone/dssone-agent", false},
		{"linux", "", false},
		{"darwin", "/usr/bin/dssone-agent", false},
		{"windows", `C:\Program Files\Dataspace\dssone-agent.exe`, false},
	} {
		if got := PackageManaged(c.goos, c.exe); got != c.want {
			t.Errorf("PackageManaged(%q, %q) = %v, want %v", c.goos, c.exe, got, c.want)
		}
	}

	// A path dpkg lists for the agent's own package counts wherever it is.
	writeFile(t, filepath.Join(info, "dssone-agent.list"), "/.\n/opt\n/opt/dssone/dssone-agent\n")
	if !PackageManaged("linux", "/opt/dssone/dssone-agent") {
		t.Error("a binary dpkg lists for dssone-agent was not seen as package-managed")
	}
	if PackageManaged("linux", "/opt/dssone/other") {
		t.Error("a binary dpkg does not list was seen as package-managed")
	}
}

func TestUpdaterRefusesADowngradeButTakesASignedRollback(t *testing.T) {
	r := newRig(t)
	writeFile(t, r.paths.Exe, "binary 1.2.0")
	down := r.publish("1.1.0")

	u := r.updater("1.2.0", nil)
	if err := u.Handle(context.Background(), down); err != nil {
		t.Fatal(err)
	}
	if s := u.Status(); s.State != protocol.UpdateRefused || r.restarted != 0 {
		t.Fatalf("a downgrade was not refused: %+v", s)
	}

	back := r.signer.offer(t, "1.1.0", true, map[string]string{file: sum([]byte("binary 1.1.0"))})
	if err := u.Handle(context.Background(), back); err != nil {
		t.Fatal(err)
	}
	if r.restarted != 1 || readFile(t, r.paths.Exe) != "binary 1.1.0" {
		t.Errorf("rollback not applied: restarted %d, exe %q", r.restarted, readFile(t, r.paths.Exe))
	}
}

func TestUpdaterRollsBackToTheBinaryItKeptWithoutDownloading(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")
	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	_, _ = OnStart(r.data, r.paths.Exe, "1.2.0", false, r.now, quiet)
	u = r.updater("1.2.0", nil)
	r.now = r.now.Add(ConfirmAfter)
	u.CheckedIn()

	// The server no longer has 1.1.0: the rollback carries no files.
	delete(r.srv.files, "1.1.0/"+file)
	calls := r.srv.calls
	back := r.signer.offer(t, "1.1.0", true, map[string]string{})
	if err := u.Handle(context.Background(), back); err != nil {
		t.Fatal(err)
	}
	if r.srv.calls != calls {
		t.Error("the rollback downloaded instead of restoring the kept binary")
	}
	if got := readFile(t, r.paths.Exe); got != "binary 1.1.0" {
		t.Errorf("exe = %q after rollback", got)
	}
	st, _ := LoadState(r.data)
	if st.Phase != phasePending || st.Target != "1.1.0" || st.Previous != "1.2.0" {
		t.Errorf("state after rollback = %+v", st)
	}
}

func TestUpdaterAfterAFallbackDoesNotTryTheSameBytesAgain(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")
	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	// The new binary crashes on every start.
	for i := 0; i <= MaxStarts; i++ {
		_, _ = OnStart(r.data, r.paths.Exe, "1.2.0", false, r.now, quiet)
	}
	if got := readFile(t, r.paths.Exe); got != "binary 1.1.0" {
		t.Fatalf("exe = %q; the fallback did not restore", got)
	}
	u = r.updater("1.1.0", nil)
	if s := u.Status(); s.State != protocol.UpdateFailed {
		t.Errorf("status after fallback = %+v", s)
	}
	calls := r.srv.calls
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if r.srv.calls != calls || r.restarted != 1 {
		t.Error("an update that did not stay up was downloaded again")
	}
}

func TestUpdaterReportsAnOfferThatDoesNotVerify(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")
	offer.Signature[0] ^= 0xff
	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), offer); !errors.Is(err, ErrBadOffer) {
		t.Fatalf("err = %v", err)
	}
	if s := u.Status(); s.State != protocol.UpdateFailed || r.srv.calls != 0 {
		t.Errorf("status = %+v, downloads %d", s, r.srv.calls)
	}
}

func TestRunVersion(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		writeFile(t, p, "#!/bin/sh\n"+body+"\n")
		return p
	}
	good := script("good", `echo 1.2.0`)
	if err := RunVersion(context.Background(), good, "1.2.0", false); err != nil {
		t.Errorf("good binary: %v", err)
	}
	if err := RunVersion(context.Background(), good, "1.3.0", false); err == nil {
		t.Error("a binary printing another version was accepted")
	}
	old := script("old", `echo 'dssone-agent: unknown command "version"' >&2; exit 2`)
	if err := RunVersion(context.Background(), old, "1.0.0", false); err == nil {
		t.Error("an agent without the version command was accepted for an upgrade")
	}
	if err := RunVersion(context.Background(), old, "1.0.0", true); err != nil {
		t.Errorf("an agent without the version command was refused for a rollback: %v", err)
	}
	if err := RunVersion(context.Background(), filepath.Join(dir, "missing"), "1.0.0", true); err == nil {
		t.Error("a binary that does not run was accepted")
	}
}

func TestOfferNeverBlocksAndKeepsTheNewest(t *testing.T) {
	r := newRig(t)
	u := r.updater("1.1.0", nil)
	u.Offer(protocol.AgentUpdate{Version: "1.2.0"})
	u.Offer(protocol.AgentUpdate{Version: "1.3.0"})
	if got := <-u.offers; got.Version != "1.3.0" {
		t.Errorf("kept %s", got.Version)
	}
}

// --- Sequence --------------------------------------------------------------

// The control plane numbers every start and rollback inside the signature.
// A device that has acted on a number refuses anything numbered at or below
// it, across restarts: an old signed rollback, replayed, does not downgrade
// it, and neither does an old start.
func TestUpdaterActsOnOffersInSequenceOnlyAndRemembersAcrossRestarts(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	body12 := []byte("binary 1.2.0")
	r.srv.files["1.2.0/"+file] = body12
	r.srv.files["1.1.0/"+file] = []byte("binary 1.1.0")
	oldRollback := r.signer.offerSeq(t, "1.0.0", true, 3, map[string]string{file: sum([]byte("binary 1.0.0"))})
	update := r.signer.offerSeq(t, "1.2.0", false, 5, map[string]string{file: sum(body12)})

	// Seq 5: 1.1.0 -> 1.2.0, recorded before the swap.
	u := r.updater("1.1.0", nil)
	if err := u.Handle(ctx, update); err != nil || r.restarted != 1 {
		t.Fatalf("update 5: %v, restarted %d", err, r.restarted)
	}
	if st, _ := LoadState(r.data); st.HighestSeq != 5 {
		t.Fatalf("highest seq on disk = %d, want 5", st.HighestSeq)
	}

	// Restart into 1.2.0 and confirm it. The mark is read back from disk.
	if _, err := OnStart(r.data, r.paths.Exe, "1.2.0", false, r.now, quiet); err != nil {
		t.Fatal(err)
	}
	u = r.updater("1.2.0", nil)
	r.now = r.now.Add(ConfirmAfter)
	u.CheckedIn()

	// Replayed: an old signed rollback, numbered before what it has done.
	if err := u.Handle(ctx, oldRollback); err != nil {
		t.Fatal(err)
	}
	if s := u.Status(); r.restarted != 1 || s.State != protocol.UpdateRefused || !strings.Contains(s.Detail, "out of order") {
		t.Fatalf("an out-of-order rollback was not refused: restarted %d, status %+v", r.restarted, s)
	}
	if got := readFile(t, r.paths.Exe); got != "binary 1.2.0" {
		t.Fatalf("exe = %q after a refused rollback", got)
	}

	// Seq 6, a real rollback to 1.1.0: in order, taken.
	back := r.signer.offerSeq(t, "1.1.0", true, 6, map[string]string{file: sum([]byte("binary 1.1.0"))})
	if err := u.Handle(ctx, back); err != nil || r.restarted != 2 {
		t.Fatalf("rollback 6: %v, restarted %d", err, r.restarted)
	}
	if got := readFile(t, r.paths.Exe); got != "binary 1.1.0" {
		t.Fatalf("exe = %q after rollback 6", got)
	}

	// Restart into 1.1.0: a fresh Updater, state only from disk.
	if _, err := OnStart(r.data, r.paths.Exe, "1.1.0", false, r.now, quiet); err != nil {
		t.Fatal(err)
	}
	u = r.updater("1.1.0", nil)
	if st, _ := LoadState(r.data); st.HighestSeq != 6 {
		t.Fatalf("highest seq after restart = %d, want 6", st.HighestSeq)
	}
	// The update it rolled back from, replayed: refused, not re-taken.
	if err := u.Handle(ctx, update); err != nil {
		t.Fatal(err)
	}
	if s := u.Status(); r.restarted != 2 || s.State != protocol.UpdateRefused {
		t.Fatalf("update 5 replayed after rollback 6 was not refused: restarted %d, status %+v", r.restarted, s)
	}
	// Seq 7, the same version as a new start: in order, taken.
	again := r.signer.offerSeq(t, "1.2.0", false, 7, map[string]string{file: sum(body12)})
	r.now = r.now.Add(ConfirmAfter)
	u.CheckedIn()
	if err := u.Handle(ctx, again); err != nil || r.restarted != 3 {
		t.Fatalf("update 7: %v, restarted %d", err, r.restarted)
	}
	if st, _ := LoadState(r.data); st.HighestSeq != 7 {
		t.Fatalf("highest seq = %d, want 7", st.HighestSeq)
	}
}

// A swap that fails leaves the mark where it was, so the same offer is
// retried rather than refused as already acted on.
func TestAFailedSwapDoesNotAdvanceTheSequence(t *testing.T) {
	r := newRig(t)
	body := []byte("binary 1.2.0")
	r.srv.files["1.2.0/"+file] = body
	offer := r.signer.offerSeq(t, "1.2.0", false, 9, map[string]string{file: sum(body)})
	r.paths.Exe = filepath.Join(t.TempDir(), "missing", "dssone-agent")
	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), offer); err == nil {
		t.Fatal("a swap into a missing directory succeeded")
	}
	if st, _ := LoadState(r.data); st.HighestSeq != 0 {
		t.Fatalf("highest seq after a failed swap = %d, want 0", st.HighestSeq)
	}
}

// An offer of the version already running moves the mark too: the machine
// is at that step, so anything signed before it is out of order here.
func TestAnOfferOfTheRunningVersionRaisesTheSequence(t *testing.T) {
	r := newRig(t)
	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), r.signer.offerSeq(t, "1.1.0", false, 4, map[string]string{})); err != nil {
		t.Fatal(err)
	}
	u = r.updater("1.1.0", nil)
	old := r.signer.offerSeq(t, "1.0.0", true, 2, map[string]string{file: sum([]byte("binary 1.0.0"))})
	if err := u.Handle(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if s := u.Status(); s == nil || s.State != protocol.UpdateRefused || r.restarted != 0 {
		t.Fatalf("a rollback numbered before the running version's offer was not refused: %+v", s)
	}
}

// The sequence is read from the signed descriptor only, so changing it means
// breaking the signature.
func TestVerifyOfferReadsTheSignedSequence(t *testing.T) {
	s := newSigner(t)
	u := s.offerSeq(t, "1.2.0", false, 42, map[string]string{file: strings.Repeat("ab", 32)})
	o, err := VerifyOffer(u, s.pub, file)
	if err != nil || o.Seq != 42 {
		t.Fatalf("VerifyOffer = %+v, %v; want seq 42", o, err)
	}
	u.Descriptor = bytes.Replace(u.Descriptor, []byte(`"seq":42`), []byte(`"seq":99`), 1)
	if _, err := VerifyOffer(u, s.pub, file); !errors.Is(err, ErrBadOffer) {
		t.Fatalf("a re-numbered descriptor verified: %v", err)
	}
	if _, err := VerifyOffer(s.offerSeq(t, "1.2.0", false, -1, map[string]string{}), s.pub, file); !errors.Is(err, ErrBadOffer) {
		t.Fatalf("a negative sequence verified: %v", err)
	}
}

// PRD Part L: an update waits for an unmetered connection -- unless the
// control plane says this version is below its minimum supported one, when it
// is taken on whatever network there is.
func TestUpdaterWaitsForAnUnmeteredNetworkUnlessRequired(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0")
	metered := true
	u := r.updater("1.1.0", func(o *Options) { o.Metered = func() bool { return metered } })

	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if r.restarted != 0 || r.srv.calls != 0 {
		t.Fatalf("metered: restarted %d, downloads %d; want neither", r.restarted, r.srv.calls)
	}

	u.SetRequired(true)
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if r.restarted != 1 {
		t.Fatalf("required update on a metered network: restarted %d, want 1", r.restarted)
	}
}
