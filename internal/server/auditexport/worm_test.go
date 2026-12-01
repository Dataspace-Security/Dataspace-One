package auditexport

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func TestVerifyDirDetectsTamperingAndValidatesCleanExport(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := manifest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	evPath := filepath.Join(dir, "audit-000000000001-000000000002.jsonl")
	b1, _ := json.Marshal(ExportedEvent{Seq: 1, Action: "login", PrevHash: "00", RowHash: "aa", HashVersion: 2, OccurredAt: time.Now().UTC().Format(time.RFC3339)})
	b2, _ := json.Marshal(ExportedEvent{Seq: 2, Action: "patch.approve", PrevHash: "aa", RowHash: "bb", HashVersion: 2, OccurredAt: time.Now().UTC().Format(time.RFC3339)})
	if err := os.WriteFile(evPath, append(append(b1, '\n'), append(b2, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fsha, err := manifest.HashFile(evPath)
	if err != nil {
		t.Fatal(err)
	}

	cp := Checkpoint{
		TenantID:  "11111111-1111-1111-1111-111111111111",
		Seq:       2,
		Hash:      "bb",
		FromSeq:   0,
		File:      filepath.Base(evPath),
		FileSHA:   fsha,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		KeyID:     manifest.KeyID(pub),
	}
	cp.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, cp.payload()))
	if err := AppendCheckpointLine(filepath.Join(dir, "checkpoints.jsonl"), cp); err != nil {
		t.Fatal(err)
	}

	rep, err := VerifyDir(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.Checkpoints != 1 || rep.Events != 2 || rep.LastSeq != 2 {
		t.Fatalf("expected clean verification, got %+v", rep)
	}

	// Tamper with exported file.
	_ = os.WriteFile(evPath, append(b1, '\n'), 0o600)
	badRep, err := VerifyDir(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if badRep.OK || len(badRep.Problems) == 0 {
		t.Fatalf("expected verification failure after tampering, got %+v", badRep)
	}
}

// A file whose bytes match the signed checkpoint can still be a lie if the
// hash chain inside it does not. The signature stays valid on purpose: this
// is the chain check, not the signature check.
func TestVerifyDirRejectsABrokenHashChain(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := manifest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	evPath := filepath.Join(dir, "audit-000000000001-000000000002.jsonl")
	b1, _ := json.Marshal(ExportedEvent{Seq: 1, Action: "login", PrevHash: "00", RowHash: "aa", HashVersion: 2, OccurredAt: time.Now().UTC().Format(time.RFC3339)})
	b2, _ := json.Marshal(ExportedEvent{Seq: 2, Action: "patch.approve", PrevHash: "not-aa", RowHash: "bb", HashVersion: 2, OccurredAt: time.Now().UTC().Format(time.RFC3339)})
	if err := os.WriteFile(evPath, append(append(b1, '\n'), append(b2, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fsha, err := manifest.HashFile(evPath)
	if err != nil {
		t.Fatal(err)
	}
	cp := Checkpoint{
		TenantID:  "11111111-1111-1111-1111-111111111111",
		Seq:       2,
		Hash:      "bb",
		FromSeq:   0,
		File:      filepath.Base(evPath),
		FileSHA:   fsha,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		KeyID:     manifest.KeyID(pub),
	}
	cp.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, cp.payload()))
	if err := AppendCheckpointLine(filepath.Join(dir, "checkpoints.jsonl"), cp); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyDir(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK {
		t.Fatalf("broken prev_hash was accepted: %+v", rep)
	}
	joined := ""
	for _, p := range rep.Problems {
		joined += p + "\n"
	}
	if !strings.Contains(joined, "prev_hash break") {
		t.Fatalf("problems = %v, want a prev_hash break", rep.Problems)
	}
}
