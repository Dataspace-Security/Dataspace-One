package selfupdate

// The CL-2 commit claimed missing/corrupt/restart-idiempotent/no-lowering
// coverage for state.json; this file is that coverage. Pure filesystem
// tests: temp data dirs, no database, no environment.

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// A data dir with no state.json is "no floor yet", not an error: LoadState
// gives back the zero State and the updater's adopt path (the offer of the
// version already running, which is the re-sync a fresh device gets) takes
// the offered sequence as its floor.
func TestMissingStateAdoptsTheServerSequence(t *testing.T) {
	data := t.TempDir()
	st, err := LoadState(data)
	if err != nil {
		t.Fatalf("a missing state.json is not an error: %v", err)
	}
	if !reflect.DeepEqual(st, State{}) {
		t.Errorf("LoadState with no state.json = %+v, want the zero State", st)
	}

	// No file on disk: the floor is zero, so an offer of the running version
	// at sequence 5 is adopted and persisted.
	r := newRig(t)
	u := r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), r.signer.offerSeq(t, "1.1.0", false, 5, map[string]string{})); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(statePath(r.data)); err != nil {
		t.Fatalf("the adopted floor was not persisted: %v", err)
	}
	if st, _ := LoadState(r.data); st.HighestSeq != 5 {
		t.Fatalf("a missing floor did not adopt the offered sequence: %+v", st)
	}

	// And a replayed step below the adopted floor is out of order from then
	// on: refused, and the floor is not re-touched.
	old := r.signer.offerSeq(t, "1.0.0", true, 3, map[string]string{file: sum([]byte("binary 1.0.0"))})
	if err := u.Handle(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if s := u.Status(); s.State != protocol.UpdateRefused || !strings.Contains(s.Detail, "out of order") || r.restarted != 0 {
		t.Errorf("a rollback below the adopted floor moved the device: restarted %d, status %+v", r.restarted, s)
	}
}

// A state.json that exists but does not parse is surfaced, not acted on:
// LoadState flags it as corrupt and resetCorruptState rewrites it to the
// zero state, which then loads clean. This is the key regression guard for
// a write that died halfway through.
func TestCorruptStateIsDetectedNotActedOn(t *testing.T) {
	for name, body := range map[string]string{
		"truncated":  `{"phase":"pending","highest_seq":`,
		"garbage":    `not json at all`,
		"empty file": ``,
	} {
		t.Run(name, func(t *testing.T) {
			data := t.TempDir()
			if err := os.MkdirAll(Dir(data), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statePath(data), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := LoadState(data)
			if err == nil || !IsCorruptState(err) {
				t.Fatalf("st=%+v, err=%v; want a CorruptStateError", st, err)
			}
			if err := resetCorruptState(data); err != nil {
				t.Fatalf("resetCorruptState: %v", err)
			}
			st, err = LoadState(data)
			if err != nil || !reflect.DeepEqual(st, State{}) {
				t.Errorf("state after the reset = %+v, %v; want the zero State with no error", st, err)
			}
		})
	}
}

// adoptSeq is a ratchet: it never lowers a healthy floor, and when the floor
// is gone (a corrupt file that startup.go discards), the offer re-teaches
// it. The corrupt half pins what startup.go actually does: OnStart sees the
// unparseable file, returns StartNormal unchanged, and rewrites it as the
// zero state, so the updater starts with no floor and re-adopts from the
// server's next offer rather than half-applying anything from the lost
// bytes.
func TestCorruptStateCannotLowerAHealthyFloor(t *testing.T) {
	// Healthy: seq 5 is on disk; an offer at seq 3 must not move the file.
	r := newRig(t)
	if err := SaveState(r.data, State{HighestSeq: 5}); err != nil {
		t.Fatal(err)
	}
	u := r.updater("1.1.0", nil)
	old := r.signer.offerSeq(t, "1.0.0", true, 3, map[string]string{file: sum([]byte("binary 1.0.0"))})
	if err := u.Handle(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	st, _ := LoadState(r.data)
	if st.HighestSeq != 5 {
		t.Fatalf("the floor was lowered to %d; a ratchet must not move backwards", st.HighestSeq)
	}
	if s := u.Status(); s.State != protocol.UpdateRefused {
		t.Errorf("status = %+v; want the older offer refused as out of order", s)
	}
	if r.restarted != 0 {
		t.Error("a refused out-of-order offer touched the binary")
	}

	// Corrupt: OnStart discards the file and the offer re-adopts the floor.
	r = newRig(t)
	if err := os.MkdirAll(Dir(r.data), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(r.data), []byte(`{"highest_seq":`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := OnStart(r.data, r.paths.Exe, "1.1.0", false, r.now, quiet)
	if err != nil || res != StartNormal {
		t.Fatalf("a corrupt state.json stopped the start: %v, %v", res, err)
	}
	if st, err := LoadState(r.data); err != nil || !reflect.DeepEqual(st, State{}) {
		t.Fatalf("OnStart did not rewrite the corrupt state as the zero State: %+v, %v", st, err)
	}
	u = r.updater("1.1.0", nil)
	if err := u.Handle(context.Background(), r.signer.offerSeq(t, "1.1.0", false, 7, map[string]string{})); err != nil {
		t.Fatal(err)
	}
	if st, _ := LoadState(r.data); st.HighestSeq != 7 {
		t.Fatalf("the lost floor was not re-adopted from the offer: %+v", st)
	}
}

// The atomic save/reload/re-save cycle leaves state.json byte-identical: a
// restart re-writes the same bytes and a second restart cycle churns
// nothing.
func TestRestartIsIdempotent(t *testing.T) {
	data := t.TempDir()
	st := State{
		Phase: phaseDone, Target: "1.2.0", TargetSHA256: "aa",
		Previous: "1.1.0", PreviousSHA256: "bb", HighestSeq: 5,
		Status: protocol.AgentUpdateStatus{State: protocol.UpdateUpdated, Target: "1.2.0", Previous: "1.1.0",
			At: time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC)},
		Abandoned: []string{"0.9.0@cc"},
	}
	if err := SaveState(data, st); err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(statePath(data))
	if err != nil {
		t.Fatal(err)
	}

	// First restart cycle: load, then save what was loaded back.
	reloaded, err := LoadState(data)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.HighestSeq != st.HighestSeq || reloaded.Phase != st.Phase ||
		reloaded.Status.At != st.Status.At || len(reloaded.Abandoned) != 1 {
		t.Fatalf("reload = %+v; the round trip changed the state", reloaded)
	}
	if err := SaveState(data, reloaded); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(statePath(data))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(orig, second) {
		t.Errorf("save/reload/save churned the file:\noriginal:\n%s\nsecond:\n%s", orig, second)
	}

	// Second restart cycle: load, save, still byte-identical.
	third, err := LoadState(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveState(data, third); err != nil {
		t.Fatal(err)
	}
	fourth, err := os.ReadFile(statePath(data))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second, fourth) {
		t.Errorf("the second restart cycle churned the file:\n%s\n%s", second, fourth)
	}

	// The corrupt-state reset writes the zero state; saving it again is
	// stable too, so a restart loop over the reset cannot grow or rewrite it.
	if err := SaveState(data, State{}); err != nil {
		t.Fatal(err)
	}
	zero, err := os.ReadFile(statePath(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveState(data, State{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(statePath(data)); !bytes.Equal(zero, got) {
		t.Errorf("saving the zero state is not stable:\n%s\n%s", zero, got)
	}
}
