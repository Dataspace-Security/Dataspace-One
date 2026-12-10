package discovery_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/discovery"
)

// TestARescanSkipsUnchangedFiles is incremental scanning: the second scan
// reads only what changed, yet still reports every finding, so the server's
// generation keeps the unchanged file in the inventory.
func TestARescanSkipsUnchangedFiles(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "Documents/customers.csv", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")
	tr.write(t, "Documents/notes.txt", "Remember to book the meeting room.\n")
	changing := tr.write(t, "Documents/later.csv", "nothing yet\n")

	sc := tr.scanner(t)
	if err := sc.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := sc.Stats()
	if first.FilesSkipped != 0 || first.FilesScanned != 3 {
		t.Fatalf("first scan stats = %+v, want 3 read and none skipped", first)
	}
	found := tr.rec.findings()
	if len(found) != 1 || found[0].SHA256 == "" || len(found[0].SHA256) != 64 {
		t.Fatalf("first scan findings = %+v, want one with a digest", found)
	}

	// One file changes (size and time); the other two do not.
	if err := os.WriteFile(changing, []byte("aadhaar "+synthAadhaar(t)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(changing, later, later); err != nil {
		t.Fatal(err)
	}
	tr.rec.batches = nil
	if err := sc.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	second := sc.Stats()
	if got := second.FilesScanned - first.FilesScanned; got != 1 {
		t.Errorf("second scan read %d files, want only the changed one", got)
	}
	if got := second.FilesSkipped; got != 2 {
		t.Errorf("second scan skipped %d files, want 2", got)
	}
	names := map[string]bool{}
	for _, f := range tr.rec.findings() {
		names[filepath.Base(f.Path)] = true
	}
	if !names["customers.csv"] || !names["later.csv"] || len(names) != 2 {
		t.Errorf("second scan reported %v, want the unchanged finding again and the new one", names)
	}
}

// TestANewAgentVersionReadsEverything: the index is keyed by what
// classification depended on, so a different agent version ignores it.
func TestANewAgentVersionReadsEverything(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "a.csv", "aadhaar "+synthAadhaar(t)+"\n")
	tr.write(t, "b.txt", "plain\n")
	v1 := tr.scanner(t, func(o *discovery.Options) { o.ContentVersion = "1.0.0" })
	if err := v1.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	v2 := tr.scanner(t, func(o *discovery.Options) { o.ContentVersion = "1.1.0" })
	if err := v2.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := v2.Stats(); st.FilesSkipped != 0 || st.FilesScanned != 2 {
		t.Fatalf("after an upgrade stats = %+v, want a full read", st)
	}
	same := tr.scanner(t, func(o *discovery.Options) { o.ContentVersion = "1.1.0" })
	if err := same.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := same.Stats(); st.FilesSkipped != 2 || st.FilesScanned != 0 {
		t.Fatalf("same version stats = %+v, want everything skipped", st)
	}
}

// TestEveryFewScansIsAFullRead catches a file edited with its timestamp put
// back, which a size-and-time check alone would miss.
func TestEveryFewScansIsAFullRead(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "a.txt", "plain\n")
	opt := func(o *discovery.Options) { o.FullRescanEvery = 2 }
	var reads []int64
	for i := 0; i < 4; i++ {
		sc := tr.scanner(t, opt)
		if err := sc.ScanOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		reads = append(reads, sc.Stats().FilesScanned)
	}
	// Full, incremental, full, incremental.
	want := []int64{1, 0, 1, 0}
	for i := range want {
		if reads[i] != want[i] {
			t.Fatalf("files read per scan = %v, want %v", reads, want)
		}
	}
}

// TestIncrementalScanningCanBeTurnedOff, and a corrupt index is an index of
// nothing rather than a stuck scanner.
func TestIncrementalScanningCanBeTurnedOff(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "a.txt", "plain\n")
	off := func(o *discovery.Options) { o.FullRescanEvery = -1 }
	for i := 0; i < 2; i++ {
		sc := tr.scanner(t, off)
		if err := sc.ScanOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := sc.Stats(); st.FilesScanned != 1 || st.FilesSkipped != 0 {
			t.Fatalf("scan %d with the index off: %+v", i, st)
		}
	}
	if err := os.WriteFile(filepath.Join(tr.dataDir, "discovery-index.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := tr.scanner(t)
	if err := sc.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := sc.Stats(); st.FilesScanned != 1 {
		t.Fatalf("corrupt index: %+v", st)
	}
}
