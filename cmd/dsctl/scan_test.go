package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dlp/internal/detection"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns
// everything it wrote. runScan prints directly to os.Stdout rather than
// returning a value, so there is no other way to assert on its output.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	fn()

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

type scanJSONLine struct {
	File        string           `json:"file"`
	Res         detection.Result `json:"result"`
	UserApplied bool             `json:"user_applied"`
}

// TestScanReportsTheLabelFloorWhenItOutranksDetection closes the gap
// docs/features/01-detection-classification.md names: `dsctl scan` used to
// call reg.Scan directly and never consulted a .dlplabel sidecar, so its
// output diverged from what the decision loop and discovery scanner both
// actually do with the same file.
func TestScanReportsTheLabelFloorWhenItOutranksDetection(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("nothing sensitive here"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runLabelSet([]string{target, "restricted"}); err != nil {
		t.Fatalf("label set: %v", err)
	}

	out := captureStdout(t, func() {
		if err := runScan([]string{"-json", target}); err != nil {
			t.Fatalf("scan: %v", err)
		}
	})

	var line scanJSONLine
	if err := json.Unmarshal([]byte(out), &line); err != nil {
		t.Fatalf("scan output did not parse as JSON: %v\noutput: %s", err, out)
	}
	if line.Res.Label.Name != detection.Restricted.Name {
		t.Errorf("label = %q, want RESTRICTED (from the floor)", line.Res.Label.Name)
	}
	if !line.UserApplied {
		t.Error("user_applied = false, want true: the floor is what raised the label")
	}
}

// TestScanDoesNotReportUserAppliedWithNoSidecar confirms the new behaviour is
// additive: a file with nothing to override reports the same, plain
// detector-derived result it always did.
func TestScanDoesNotReportUserAppliedWithNoSidecar(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("nothing sensitive here"), 0o644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		if err := runScan([]string{"-json", target}); err != nil {
			t.Fatalf("scan: %v", err)
		}
	})

	var line scanJSONLine
	if err := json.Unmarshal([]byte(out), &line); err != nil {
		t.Fatalf("scan output did not parse as JSON: %v\noutput: %s", err, out)
	}
	if line.UserApplied {
		t.Error("user_applied = true, want false: there is no sidecar for this file")
	}
	if line.Res.Label.Name != detection.Internal.Name {
		t.Errorf("label = %q, want INTERNAL (plain detector default)", line.Res.Label.Name)
	}
}

// TestScanNeverLowersAnAlreadyHigherLabel mirrors the decision loop's own
// raise-never-lower rule: a floor below what detection already found must
// have no effect, the same as internal/agent/decision/loop.go's
// `found.Label.Rank < floor.Rank` guard.
func TestScanNeverLowersAnAlreadyHigherLabel(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secrets.txt")
	// A real AWS access key the aws_access_key detector recognises
	// deterministically (internal/detection/engine_test.go uses the same
	// value), which classify() maps straight to Restricted.
	content := "aws_access_key_id = AKIA686MRZBFFXOIL4CS"
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runLabelSet([]string{target, "internal"}); err != nil {
		t.Fatalf("label set: %v", err)
	}

	out := captureStdout(t, func() {
		if err := runScan([]string{"-json", target}); err != nil {
			t.Fatalf("scan: %v", err)
		}
	})

	var line scanJSONLine
	if err := json.Unmarshal([]byte(out), &line); err != nil {
		t.Fatalf("scan output did not parse as JSON: %v\noutput: %s", err, out)
	}
	if line.Res.Label.Name != detection.Restricted.Name {
		t.Errorf("label = %q, want RESTRICTED -- a lower floor must never lower it", line.Res.Label.Name)
	}
	if line.UserApplied {
		t.Error("user_applied = true, want false: the floor did not outrank detection, so it did not act")
	}
}

// TestScanTextOutputNotesTheLabelFloor is the human-readable path's own
// version of the JSON assertion above.
func TestScanTextOutputNotesTheLabelFloor(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("nothing sensitive here"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runLabelSet([]string{target, "confidential"}); err != nil {
		t.Fatalf("label set: %v", err)
	}

	out := captureStdout(t, func() {
		if err := runScan([]string{target}); err != nil {
			t.Fatalf("scan: %v", err)
		}
	})

	if !bytes.Contains([]byte(out), []byte("CONFIDENTIAL")) {
		t.Errorf("text output = %q, want it to name the floored label", out)
	}
	if !bytes.Contains([]byte(out), []byte("via label floor")) {
		t.Errorf("text output = %q, want a note that the label came from the floor", out)
	}
}
