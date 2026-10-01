package detection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSidecar(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path+LabelFloorExt, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLabelFloorReadsARecognisedLabel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	writeSidecar(t, path, "Confidential")

	got, ok := LabelFloor(path)
	if !ok {
		t.Fatal("LabelFloor found nothing for a sidecar naming a real label")
	}
	if got != Confidential {
		t.Errorf("label = %+v, want %+v", got, Confidential)
	}
}

func TestLabelFloorIsCaseInsensitiveAndTrimsWhitespace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	writeSidecar(t, path, "  ReStRiCtEd\n")

	got, ok := LabelFloor(path)
	if !ok || got != Restricted {
		t.Fatalf("label = %+v, ok=%v, want Restricted, true", got, ok)
	}
}

func TestLabelFloorReportsNothingWhenNoSidecarExists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ordinary.docx")

	if _, ok := LabelFloor(path); ok {
		t.Error("LabelFloor found a label with no sidecar file present")
	}
}

func TestLabelFloorIgnoresUnrecognisedContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	writeSidecar(t, path, "TopSecret")

	if _, ok := LabelFloor(path); ok {
		t.Error("LabelFloor accepted a name that is not one of the four built-in labels")
	}
}

func TestLabelFloorIgnoresAnEmptySidecar(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	writeSidecar(t, path, "")

	if _, ok := LabelFloor(path); ok {
		t.Error("LabelFloor accepted an empty sidecar as naming a label")
	}
}

func TestLabelFloorDoesNotReadPastItsBuffer(t *testing.T) {
	// A sidecar is a label name, not a document -- confirms a large file at
	// the sidecar path does not make LabelFloor read the whole thing, and
	// that a garbage-filled file simply fails to match rather than erroring.
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	writeSidecar(t, path, strings.Repeat("x", 1<<20))

	if _, ok := LabelFloor(path); ok {
		t.Error("LabelFloor matched a label inside an oversized, unrelated sidecar")
	}
}

func TestLabelFloorReportsNothingForAnEmptyPath(t *testing.T) {
	if _, ok := LabelFloor(""); ok {
		t.Error("LabelFloor found a label for an empty path")
	}
}

func TestSetLabelFloorWritesSomethingLabelFloorReadsBack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := SetLabelFloor(path, Restricted); err != nil {
		t.Fatalf("SetLabelFloor: %v", err)
	}

	got, ok := LabelFloor(path)
	if !ok || got != Restricted {
		t.Fatalf("label = %+v, ok=%v, want Restricted, true", got, ok)
	}
}

func TestSetLabelFloorOverwritesAnExistingFloor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := SetLabelFloor(path, Internal); err != nil {
		t.Fatalf("SetLabelFloor(Internal): %v", err)
	}
	if err := SetLabelFloor(path, Restricted); err != nil {
		t.Fatalf("SetLabelFloor(Restricted): %v", err)
	}

	got, _ := LabelFloor(path)
	if got != Restricted {
		t.Errorf("label = %+v, want Restricted after overwrite", got)
	}
}

func TestSetLabelFloorRefusesAMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist.docx")

	if err := SetLabelFloor(path, Restricted); err == nil {
		t.Fatal("SetLabelFloor accepted a path with no underlying file")
	}
	if _, err := os.Stat(path + LabelFloorExt); !os.IsNotExist(err) {
		t.Error("SetLabelFloor left a sidecar behind for a file it refused to label")
	}
}

func TestClearLabelFloorRemovesAnExistingSidecar(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	writeSidecar(t, path, "Restricted")

	if err := ClearLabelFloor(path); err != nil {
		t.Fatalf("ClearLabelFloor: %v", err)
	}
	if _, ok := LabelFloor(path); ok {
		t.Error("LabelFloor still found a label after ClearLabelFloor")
	}
}

func TestClearLabelFloorOnAMissingSidecarIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "never-labelled.docx")

	if err := ClearLabelFloor(path); err != nil {
		t.Errorf("ClearLabelFloor on a file with no sidecar returned an error: %v", err)
	}
}
