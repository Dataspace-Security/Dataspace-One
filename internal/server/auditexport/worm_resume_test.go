package auditexport

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// A second export must start after the checkpoint. Re-reading the oldest
// rows and skipping them would rewrite nothing new once those rows are
// already past last_seq, and it would rewrite the first file if it did
// not resume.
func TestExportResumesAfterLastSeq(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "worm-resume")
	ctx := context.Background()
	for range 3 {
		if _, err := env.DB.AppendAudit(ctx, store.AuditEntry{
			TenantID: tenant.ID, Action: "login", ActorEmail: "a@example.com",
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, priv, err := manifest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	x := &Exporter{DB: env.DB, Dir: t.TempDir(), Key: priv}

	first, err := x.ExportTenant(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.FromSeq != 0 || first.Seq != 3 {
		t.Fatalf("first checkpoint = from %d seq %d, want 0..3", first.FromSeq, first.Seq)
	}
	firstPath := filepath.Join(x.Dir, tenant.ID.String(), first.File)
	firstBytes, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if _, err := env.DB.AppendAudit(ctx, store.AuditEntry{
			TenantID: tenant.ID, Action: "patch.approve", ActorEmail: "a@example.com",
		}); err != nil {
			t.Fatal(err)
		}
	}
	second, err := x.ExportTenant(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if second.FromSeq != first.Seq || second.Seq != 5 {
		t.Fatalf("second checkpoint = from %d seq %d, want %d..5", second.FromSeq, second.Seq, first.Seq)
	}
	still, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, still) {
		t.Fatal("the first export file was rewritten")
	}
	secondPath := filepath.Join(x.Dir, tenant.ID.String(), second.File)
	raw, err := os.ReadFile(secondPath)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var seqs []int64
	for dec.More() {
		var ev ExportedEvent
		if err := dec.Decode(&ev); err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, ev.Seq)
	}
	if len(seqs) != 2 || seqs[0] != 4 || seqs[1] != 5 {
		t.Fatalf("second file seqs = %v, want [4 5]", seqs)
	}

	third, err := x.ExportTenant(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if third.Seq != 0 || third.File != "" {
		t.Fatalf("export with nothing new = %+v, want an empty checkpoint", third)
	}
}
