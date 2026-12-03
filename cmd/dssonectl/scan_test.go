package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns
// everything it wrote. runScan prints directly to os.Stdout rather than
// returning a value, so there is no other way to assert on its output.
//
// The pipe is drained on a separate goroutine, started before fn runs, not
// after: an OS pipe's buffer is finite (typically 64KB on Linux), and
// reading it only once fn has already returned would deadlock the moment a
// scan's output exceeds that -- fn blocked writing into a full pipe with
// nothing on the other end to drain it yet.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	orig := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return <-done
}

// TestCaptureStdoutDoesNotDeadlockOnLargeOutput is captureStdout's own
// regression test: an earlier version read the pipe only after fn returned,
// which deadlocked the instant fn wrote more than the pipe's buffer (64KB on
// Linux) -- fn blocked inside a full pipe with nothing yet draining it.
// Called directly on the test's own goroutine, not wrapped in another one:
// testing.T.FailNow (what t.Fatal calls inside captureStdout) must run on
// the goroutine executing the test function, never a spawned one, so a
// reintroduced deadlock here fails this test the ordinary way -- the run
// hangs and the surrounding `go test` timeout catches it -- rather than
// risking a second, subtler bug in the regression test written to catch the
// first one.
func TestCaptureStdoutDoesNotDeadlockOnLargeOutput(t *testing.T) {
	const target = 200 * 1024 // comfortably past a 64KB pipe buffer
	out := captureStdout(t, func() {
		chunk := strings.Repeat("a", 4096)
		for n := 0; n < target; n += len(chunk) {
			fmt.Print(chunk)
		}
	})
	if len(out) < target {
		t.Fatalf("captured %d bytes, want at least %d", len(out), target)
	}
}

type scanJSONLine struct {
	File        string           `json:"file"`
	Res         detection.Result `json:"result"`
	UserApplied bool             `json:"user_applied"`
}

// TestScanReportsTheLabelFloorWhenItOutranksDetection closes the gap
// docs/features/01-detection-classification.md names: `dssonectl scan` used to
// call reg.Scan directly and never consulted a .dlplabel sidecar, so its
// output diverged from what the decision loop and discovery scanner both
// actually do with the same file.
func TestScanReportsTheLabelFloorWhenItOutranksDetection(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("nothing sensitive here"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runLabelSet(nil, []string{target, "restricted"}); err != nil {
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
	if err := runLabelSet(nil, []string{target, "internal"}); err != nil {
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
	if err := runLabelSet(nil, []string{target, "confidential"}); err != nil {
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

func TestScanHonoursAWorkspaceLabelOnlyWhenTheHierarchyIsGiven(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("nothing sensitive here"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target+detection.LabelFloorExt, []byte("Client secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	labels := filepath.Join(dir, "labels.txt")
	if err := os.WriteFile(labels, []byte("Client secret 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	plain := captureStdout(t, func() {
		if err := runScan([]string{"-json", target}); err != nil {
			t.Fatal(err)
		}
	})
	var without scanJSONLine
	if err := json.Unmarshal([]byte(plain), &without); err != nil {
		t.Fatal(err)
	}
	if without.UserApplied || without.Res.Label.Name == "Client secret" {
		t.Fatalf("without -labels the custom sidecar was treated as a floor: %+v", without)
	}

	marked := captureStdout(t, func() {
		if err := runScan([]string{"-json", "-labels", labels, target}); err != nil {
			t.Fatal(err)
		}
	})
	var with scanJSONLine
	if err := json.Unmarshal([]byte(marked), &with); err != nil {
		t.Fatal(err)
	}
	if !with.UserApplied || with.Res.Label.Name != "Client secret" || with.Res.Label.Rank != 5 {
		t.Fatalf("with -labels = %+v", with)
	}
}
