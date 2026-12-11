package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/quarantine"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const remediateDevice = "6f1c2a8e-0000-4000-8000-000000000001"

// fakeVault records what remediation asked of the vault.
type fakeVault struct {
	quarantined []string
	released    []string
}

func (v *fakeVault) QuarantineNoted(path, _ string, note func(quarantine.Entry) string) (quarantine.Entry, error) {
	v.quarantined = append(v.quarantined, path)
	if err := os.Remove(path); err != nil {
		return quarantine.Entry{}, err
	}
	e := quarantine.Entry{ID: strings.Repeat("ab", 16), OriginalPath: path, SHA256: "deadbeef"}
	if err := os.WriteFile(path+quarantine.NoteSuffix, []byte(note(e)), 0o600); err != nil {
		return quarantine.Entry{}, err
	}
	return e, nil
}

func (v *fakeVault) Release(id string) (quarantine.Entry, error) {
	if id != strings.Repeat("ab", 16) {
		return quarantine.Entry{}, os.ErrNotExist
	}
	v.released = append(v.released, id)
	return quarantine.Entry{ID: id, OriginalPath: "/restored/here"}, nil
}

type remediateRig struct {
	r     *remediator
	priv  ed25519.PrivateKey
	vault *fakeVault
	now   time.Time
	enc   []string
}

func newRemediateRig(t *testing.T) *remediateRig {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rig := &remediateRig{priv: priv, vault: &fakeVault{}, now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	rig.r = &remediator{
		pinned: pub, deviceID: remediateDevice, now: func() time.Time { return rig.now },
		encrypt: func(p string) (string, error) {
			rig.enc = append(rig.enc, p)
			return p + ".dssenc", nil
		},
		vault: rig.vault,
	}
	return rig
}

func (rig *remediateRig) command(t *testing.T, g protocol.RemediationGrant, key ed25519.PrivateKey) json.RawMessage {
	t.Helper()
	if g.DeviceID == "" {
		g.DeviceID = remediateDevice
	}
	if g.ActionID == "" {
		g.ActionID = "act-1"
	}
	if g.IssuedAt.IsZero() {
		g.IssuedAt = rig.now.Add(-time.Minute)
		g.ExpiresAt = rig.now.Add(time.Hour)
	}
	signed, err := protocol.SignRemediationGrant(g, func(b []byte) []byte { return ed25519.Sign(key, b) })
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw, _ := json.Marshal(protocol.RemediatePayload{Grant: signed})
	return raw
}

func writeFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func remediateResultOf(t *testing.T, res protocol.CommandResult) protocol.RemediateResult {
	t.Helper()
	if res.Error != "" {
		t.Fatalf("command failed: %s", res.Error)
	}
	var out protocol.RemediateResult
	if err := json.Unmarshal(res.Result, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A move takes the file into the secure folder and leaves a note; the undo
// puts it back and removes the note.
func TestRemediateMoveAndRestore(t *testing.T) {
	rig := newRemediateRig(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "home", "priya", "customers.csv")
	secure := filepath.Join(dir, "secure")
	writeFile(t, src, "aadhaar,pan\n")

	out := remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateMove, Path: src, DestDir: secure,
	}, rig.priv)))
	if out.Path != filepath.Join(secure, "customers.csv") || out.ActionID != "act-1" || out.SHA256 == "" {
		t.Fatalf("result = %+v", out)
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the original is still there: %v", err)
	}
	if _, err := os.Stat(src + MovedNoteSuffix); err != nil {
		t.Fatalf("no note left behind: %v", err)
	}
	if fi, err := os.Stat(secure); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("secure folder = %v, %v", fi, err)
	}

	// A second file of the same name does not overwrite the first.
	writeFile(t, src, "second")
	out2 := remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateMove, Path: src, DestDir: secure, ActionID: "act-2",
	}, rig.priv)))
	if out2.Path != filepath.Join(secure, "customers (2).csv") {
		t.Fatalf("second move = %q", out2.Path)
	}
	_ = os.Remove(src + MovedNoteSuffix)
	_ = os.Remove(out2.Path)

	// Restore: refused out of anywhere but the secure folder.
	outside := filepath.Join(dir, "elsewhere.txt")
	writeFile(t, outside, "x")
	if res := rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateRestoreMove, Path: outside, RestoreTo: src, DestDir: secure,
	}, rig.priv)); res.Error == "" || !strings.Contains(res.Error, "not in the secure folder") {
		t.Fatalf("restore from outside = %+v", res)
	}
	back := remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateRestoreMove, Path: out.Path, RestoreTo: src, DestDir: secure,
	}, rig.priv)))
	if back.Path != src {
		t.Fatalf("restore = %+v", back)
	}
	if b, err := os.ReadFile(src); err != nil || string(b) != "aadhaar,pan\n" {
		t.Fatalf("restored content = %q, %v", b, err)
	}
	if _, err := os.Stat(src + MovedNoteSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the note was not removed on restore")
	}
	// A restore never overwrites what is at the original path now.
	writeFile(t, filepath.Join(secure, "again.csv"), "y")
	if res := rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateRestoreMove, Path: filepath.Join(secure, "again.csv"), RestoreTo: src, DestDir: secure,
	}, rig.priv)); !strings.Contains(res.Error, "not overwritten") {
		t.Fatalf("overwrite = %+v", res)
	}
}

// Rule: never delete without the approval token in the signed command.
func TestRemediateDeleteNeedsTheApprovalInTheSignedGrant(t *testing.T) {
	rig := newRemediateRig(t)
	p := filepath.Join(t.TempDir(), "old-export.xlsx")
	writeFile(t, p, "pan")

	// The signer refuses to make such a grant at all...
	if _, err := protocol.SignRemediationGrant(protocol.RemediationGrant{
		DeviceID: remediateDevice, ActionID: "a", Action: protocol.RemediateDelete, Path: p,
		IssuedAt: rig.now, ExpiresAt: rig.now.Add(time.Hour),
	}, func(b []byte) []byte { return ed25519.Sign(rig.priv, b) }); !errors.Is(err, protocol.ErrRemediationNoApproval) {
		t.Fatalf("sign without approval = %v", err)
	}
	// ...and the agent refuses one signed by hand with the right key.
	g := protocol.RemediationGrant{
		Purpose: "remediation-grant", DeviceID: remediateDevice, ActionID: "a", Action: protocol.RemediateDelete,
		Path: p, IssuedAt: rig.now, ExpiresAt: rig.now.Add(time.Hour),
	}
	body, _ := json.Marshal(g)
	forged, _ := json.Marshal(protocol.RemediatePayload{Grant: protocol.SignedRemediationGrant{
		Payload: body, Signature: ed25519.Sign(rig.priv, append([]byte(protocol.RemediationGrantContext), body...)),
	}})
	if res := rig.r.answer(forged); !strings.Contains(res.Error, "approval") {
		t.Fatalf("unapproved delete = %+v", res)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("the file was deleted without an approval")
	}
	// perform itself refuses too, for any future caller that skips Open.
	if _, err := rig.r.perform(g); !errors.Is(err, protocol.ErrRemediationNoApproval) {
		t.Fatalf("perform without approval = %v", err)
	}

	out := remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateDelete, Path: p, ApprovalID: "6c1d0000-0000-4000-8000-00000000abcd",
	}, rig.priv)))
	if out.SHA256 == "" {
		t.Fatalf("delete result = %+v", out)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("approved delete left the file")
	}
}

// Forged, misdirected and stale grants do nothing.
func TestRemediateRefusesBadGrants(t *testing.T) {
	rig := newRemediateRig(t)
	p := filepath.Join(t.TempDir(), "a.txt")
	writeFile(t, p, "x")
	_, other, _ := ed25519.GenerateKey(rand.Reader)

	cases := map[string]json.RawMessage{
		"wrong key":    rig.command(t, protocol.RemediationGrant{Action: protocol.RemediateEncrypt, Path: p}, other),
		"other device": rig.command(t, protocol.RemediationGrant{Action: protocol.RemediateEncrypt, Path: p, DeviceID: "someone-else"}, rig.priv),
		"expired": rig.command(t, protocol.RemediationGrant{Action: protocol.RemediateEncrypt, Path: p,
			IssuedAt: rig.now.Add(-2 * time.Hour), ExpiresAt: rig.now.Add(-time.Hour)}, rig.priv),
		"malformed": json.RawMessage(`{"grant":"nope"}`),
	}
	for name, cmd := range cases {
		if res := rig.r.answer(cmd); res.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(rig.enc) != 0 {
		t.Fatalf("encrypted on a bad grant: %v", rig.enc)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
}

func TestRemediateEncryptAndQuarantine(t *testing.T) {
	rig := newRemediateRig(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "card-dump.txt")
	writeFile(t, p, "4111")

	out := remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{Action: protocol.RemediateEncrypt, Path: p}, rig.priv)))
	if out.Path != p+".dssenc" || len(rig.enc) != 1 {
		t.Fatalf("encrypt = %+v %v", out, rig.enc)
	}

	// A symlink is never followed.
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(p, link); err == nil {
		if res := rig.r.answer(rig.command(t, protocol.RemediationGrant{Action: protocol.RemediateQuarantine, Path: link}, rig.priv)); res.Error == "" {
			t.Fatal("quarantined through a symlink")
		}
	}

	q := remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{Action: protocol.RemediateQuarantine, Path: p}, rig.priv)))
	if q.QuarantineID == "" || len(rig.vault.quarantined) != 1 {
		t.Fatalf("quarantine = %+v", q)
	}
	if _, err := os.Stat(p + quarantine.NoteSuffix); err != nil {
		t.Fatalf("no quarantine note: %v", err)
	}
	back := remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateRestoreQuarantine, Path: p, RestoreTo: p, QuarantineID: q.QuarantineID,
	}, rig.priv)))
	if back.Path != "/restored/here" || len(rig.vault.released) != 1 {
		t.Fatalf("restore quarantine = %+v", back)
	}

	// No vault: refused, not a panic.
	rig.r.vault = nil
	writeFile(t, p, "again")
	if res := rig.r.answer(rig.command(t, protocol.RemediationGrant{Action: protocol.RemediateQuarantine, Path: p}, rig.priv)); !strings.Contains(res.Error, "vault") {
		t.Fatalf("no vault = %+v", res)
	}
}

// A note name the user planted as a symlink is never written through: the
// symlink's target is untouched and the note goes to a sibling name.
func TestRemediateMoveNoteNeverFollowsAPlantedSymlink(t *testing.T) {
	rig := newRemediateRig(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "home", "priya", "customers.csv")
	secure := filepath.Join(dir, "secure")
	writeFile(t, src, "aadhaar,pan\n")
	victim := filepath.Join(dir, "shadow")
	writeFile(t, victim, "root:secret\n")
	if err := os.Symlink(victim, src+MovedNoteSuffix); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	remediateResultOf(t, rig.r.answer(rig.command(t, protocol.RemediationGrant{
		Action: protocol.RemediateMove, Path: src, DestDir: secure,
	}, rig.priv)))
	if b, _ := os.ReadFile(victim); string(b) != "root:secret\n" {
		t.Fatalf("the symlink's target was written: %q", b)
	}
	if fi, err := os.Lstat(src + MovedNoteSuffix); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the planted symlink was replaced: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(src), "customers.csv.moved (2).txt")); err != nil {
		t.Fatalf("no note at the sibling name: %v", err)
	}
}
