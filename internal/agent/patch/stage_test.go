package agent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func tpPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

func tpSum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// tpStaged writes a staged item for the ticket directly, without a Trust.
func tpStaged(t *testing.T, s *StageStore, priv ed25519.PrivateKey, tk protocol.PatchTicket, payload []byte, st StageState, now time.Time) *Staged {
	t.Helper()
	sig := signTicket(t, priv, tk)
	it, err := s.Put(sig, tk, now)
	if err != nil {
		t.Fatal(err)
	}
	if payload != nil {
		if err := os.WriteFile(it.PayloadPath(), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st.CreatedAt = now
	if st.State == "" {
		st.State = TargetStaged
	}
	if st.Reported == "" {
		st.Reported = TargetAssigned
	}
	it.State = st
	if err := it.Save(st.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	return it
}

func tpTicketFor(pub ed25519.PublicKey, deployment string, payload []byte) protocol.PatchTicket {
	tk := baseTicket(pub)
	tk.DeploymentID = deployment
	tk.SHA256 = tpSum(payload)
	tk.Size = int64(len(payload))
	tk.Package = tpPackageJSON(tk.PackageID, payload)
	return tk
}

func newTPStore(t *testing.T) *StageStore {
	t.Helper()
	s, err := OpenStageStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStageNameRejectsUnsafeIdentifiers(t *testing.T) {
	pub, _ := newTicketKey(t)
	payload := tpPayload(64)
	cases := []struct {
		name       string
		deployment string
		sha        string
		ok         bool
	}{
		{"normal", "d-1", tpSum(payload), true},
		{"path traversal", "../escape", tpSum(payload), false},
		{"separator", "a/b", tpSum(payload), false},
		{"backslash", `a\b`, tpSum(payload), false},
		{"dot", ".", tpSum(payload), false},
		{"empty", "", tpSum(payload), false},
		{"short sha", "d-1", "abc", false},
		{"non-hex sha", "d-1", "zz" + tpSum(payload)[2:], false},
	}
	for _, c := range cases {
		tk := tpTicketFor(pub, "d-1", payload)
		tk.DeploymentID, tk.SHA256 = c.deployment, c.sha
		_, err := stageDirName(tk)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestStageVerify(t *testing.T) {
	pub, priv := newTicketKey(t)
	good := tpPayload(2048)
	now := tkNow

	cases := []struct {
		name    string
		payload func() []byte // nil: no payload file
		ok      bool
	}{
		{"matches", func() []byte { return good }, true},
		{"missing file", nil, false},
		{"one flipped byte", func() []byte { b := append([]byte(nil), good...); b[100] ^= 1; return b }, false},
		{"truncated", func() []byte { return good[:len(good)-1] }, false},
		{"extended", func() []byte { return append(append([]byte(nil), good...), 0) }, false},
		{"empty", func() []byte { return []byte{} }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newTPStore(t)
			tk := tpTicketFor(pub, "d-1", good)
			var p []byte
			if c.payload != nil {
				p = c.payload()
			}
			it := tpStaged(t, s, priv, tk, p, StageState{}, now)
			err := it.Verify(tk)
			if c.ok && err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !c.ok {
				if !errors.Is(err, ErrStagedMismatch) || !errors.Is(err, ErrUnverifiedPatch) {
					t.Fatalf("Verify = %v, want ErrStagedMismatch wrapping ErrUnverifiedPatch", err)
				}
			}
		})
	}
}

func TestStageStatePersistsAtomically(t *testing.T) {
	pub, priv := newTicketKey(t)
	s := newTPStore(t)
	tk := tpTicketFor(pub, "d-7", tpPayload(10))
	it := tpStaged(t, s, priv, tk, nil, StageState{State: TargetDeferred, DeferCount: 2, DeferredUntil: tkNow.Add(time.Hour)}, tkNow)

	got, err := s.Load(it.Name())
	if err != nil {
		t.Fatal(err)
	}
	if got.State.State != TargetDeferred || got.State.DeferCount != 2 || !got.State.DeferredUntil.Equal(tkNow.Add(time.Hour)) {
		t.Errorf("state not persisted: %+v", got.State)
	}
	entries, _ := os.ReadDir(it.Dir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" || len(e.Name()) > 0 && e.Name()[0] == '.' {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
	if found, ok := s.Find("d-7", "pkg-1"); !ok || found.Name() != it.Name() {
		t.Errorf("Find did not return the item: %v %v", found, ok)
	}
	if _, ok := s.Find("d-7", "other"); ok {
		t.Error("Find matched a different package")
	}
}

func TestPutRestartsATerminalTargetAndKeepsAnActiveOne(t *testing.T) {
	pub, priv := newTicketKey(t)
	s := newTPStore(t)
	payload := tpPayload(32)
	tk := tpTicketFor(pub, "d-1", payload)

	it := tpStaged(t, s, priv, tk, payload, StageState{State: TargetStaged, BytesDone: 32}, tkNow)
	again, err := s.Put(signTicket(t, priv, tk), tk, tkNow.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if again.State.State != TargetStaged || again.State.BytesDone != 32 {
		t.Errorf("an active target lost its progress: %+v", again.State)
	}

	it.State.State = TargetFailed
	if err := it.Save(tkNow); err != nil {
		t.Fatal(err)
	}
	restarted, err := s.Put(signTicket(t, priv, tk), tk, tkNow.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if restarted.State.State != TargetAssigned || restarted.State.Reported != TargetAssigned {
		t.Errorf("a failed target re-assigned by the server must start over, got %+v", restarted.State)
	}
	if _, err := os.Stat(restarted.PayloadPath()); !os.IsNotExist(err) {
		t.Error("the old payload survived a restart of the assignment")
	}

	done := tpStaged(t, s, priv, tpTicketFor(pub, "d-2", payload), payload, StageState{State: TargetInstalled}, tkNow)
	kept, err := s.Put(signTicket(t, priv, tpTicketFor(pub, "d-2", payload)), tpTicketFor(pub, "d-2", payload), tkNow.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if kept.State.State != TargetInstalled || kept.Name() != done.Name() {
		t.Errorf("an installed target was started again: %+v", kept.State)
	}
}

func TestStageCleanup(t *testing.T) {
	pub, priv := newTicketKey(t)
	now := tkNow.Add(10 * 24 * time.Hour) // far enough for every retention rule
	payload := tpPayload(1000)

	type item struct {
		deployment string
		mut        func(*protocol.PatchTicket)
		state      StageState
		part       time.Time // non-zero: a .part file with this mtime
	}
	fresh := now.Add(-time.Hour)

	cases := []struct {
		name     string
		it       item
		cancel   []string
		wantKept bool
	}{
		{"healthy staged item is kept", item{deployment: "d-1", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(time.Hour) }, state: StageState{State: TargetStaged, UpdatedAt: fresh}}, nil, true},
		{"cancelled deployment is removed", item{deployment: "d-2", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(time.Hour) }, state: StageState{State: TargetStaged, UpdatedAt: fresh}}, []string{"d-2"}, false},
		{"another deployment's cancel does not touch it", item{deployment: "d-3", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(time.Hour) }, state: StageState{State: TargetStaged, UpdatedAt: fresh}}, []string{"d-9"}, true},
		{"expired ticket is removed", item{deployment: "d-4", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(-time.Second) }, state: StageState{State: TargetStaged, UpdatedAt: fresh}}, nil, false},
		{"failed leftover older than 7d is removed", item{deployment: "d-5", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(time.Hour) }, state: StageState{State: TargetFailed, UpdatedAt: now.Add(-8 * 24 * time.Hour)}}, nil, false},
		{"recent failure is kept", item{deployment: "d-6", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(time.Hour) }, state: StageState{State: TargetFailed, UpdatedAt: now.Add(-24 * time.Hour)}}, nil, true},
		{"installed record older than a day is removed", item{deployment: "d-7", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(time.Hour) }, state: StageState{State: TargetInstalled, UpdatedAt: now.Add(-25 * time.Hour)}}, nil, false},
		{"installing is never touched, even when cancelled and expired", item{deployment: "d-8", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(-time.Hour) }, state: StageState{State: TargetInstalling, UpdatedAt: fresh}}, []string{"d-8"}, true},
		{"a stale .part is deleted but the item stays", item{deployment: "d-10", mut: func(tk *protocol.PatchTicket) { tk.NotAfter = now.Add(time.Hour) }, state: StageState{State: TargetDownloading, UpdatedAt: fresh}, part: now.Add(-25 * time.Hour)}, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newTPStore(t)
			tk := tpTicketFor(pub, c.it.deployment, payload)
			c.it.mut(&tk)
			it := tpStaged(t, s, priv, tk, nil, c.it.state, now.Add(-9*24*time.Hour))
			if !c.it.part.IsZero() {
				if err := os.WriteFile(it.PartPath(), []byte("partial"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(it.PartPath(), c.it.part, c.it.part); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Cleanup(c.cancel, now); err != nil {
				t.Fatal(err)
			}
			_, err := os.Stat(it.Dir)
			if kept := err == nil; kept != c.wantKept {
				t.Fatalf("kept = %v, want %v", kept, c.wantKept)
			}
			if !c.it.part.IsZero() {
				if _, err := os.Stat(it.PartPath()); !os.IsNotExist(err) {
					t.Error("a .part older than 24h was not deleted")
				}
			}
		})
	}
}

func TestStageCleanupEnforcesTheDiskCapOldestFirst(t *testing.T) {
	pub, priv := newTicketKey(t)
	s := newTPStore(t)
	s.CapBytes = 2500
	now := tkNow
	payload := tpPayload(1000)

	var items []*Staged
	for i, d := range []string{"d-old", "d-mid", "d-new"} {
		tk := tpTicketFor(pub, d, payload)
		tk.NotAfter = now.Add(24 * time.Hour)
		items = append(items, tpStaged(t, s, priv, tk, payload,
			StageState{State: TargetStaged, UpdatedAt: now}, now.Add(time.Duration(i)*time.Minute)))
	}
	if _, err := s.Cleanup(nil, now); err != nil {
		t.Fatal(err)
	}
	for i, it := range items {
		_, err := os.Stat(it.Dir)
		kept := err == nil
		if want := i != 0; kept != want { // 3000 bytes > 2500: only the oldest goes
			t.Errorf("%s kept = %v, want %v", it.Name(), kept, want)
		}
	}
}

func TestHasStagedState(t *testing.T) {
	dir := t.TempDir()
	if HasStagedState(dir) {
		t.Fatal("an empty data dir reported staged state")
	}
	if HasStagedState(filepath.Join(dir, "nope")) {
		t.Fatal("a missing dir reported staged state")
	}
	if err := os.MkdirAll(filepath.Join(dir, "patch", "staged", "d-1__x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !HasStagedState(dir) {
		t.Fatal("a staged directory was not detected")
	}
}

// Downloaded patches live in <data>/Patches; an agent's old <data>/patch
// folder moves there with what it holds.
func TestThePatchFolderMovesToPatches(t *testing.T) {
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "patch", "staged", "d-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStageStore(data); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, PatchesDir, "staged", "d-1")); err != nil {
		t.Fatal("the staged work did not move to Patches")
	}
	if _, err := os.Stat(filepath.Join(data, "patch")); !os.IsNotExist(err) {
		t.Fatal("the old folder is still there")
	}
}
