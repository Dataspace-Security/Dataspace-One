package decision_test

import (
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/decision"
)

func smallWindowLoop() *decision.Loop {
	return decision.New(fixedBundle{blockRestrictedOnUSB()}, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1", DefaultUser: "samiran@bank.example",
		Now:             func() time.Time { return time.Now().UTC() },
		MaxInspectBytes: 64 << 10,
	})
}

// DLP-7: identifiers placed after the first inspection window are found, and
// the file is no longer reported as truncated once all of it was read.
func TestDataPastTheFirstWindowIsInspected(t *testing.T) {
	loop := smallWindowLoop()
	body := strings.Repeat("x", 200<<10) + "\nAadhaar " + synthAadhaar(t) + "\n"
	path, size := writeFile(t, "export.csv", body)

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Event.Classification.Label != "RESTRICTED" {
		t.Fatalf("label = %q, want RESTRICTED from data past the first window", got.Event.Classification.Label)
	}
}

// Two files that share their first window but differ after it must not
// share a cached verdict.
func TestTheVerdictCacheCoversTheWholeFile(t *testing.T) {
	loop := smallWindowLoop()
	head := strings.Repeat("x", 100<<10)
	clean, cs := writeFile(t, "a.csv", head+"\nnothing here\n")
	dirty, ds := writeFile(t, "b.csv", head+"\nAadhaar "+synthAadhaar(t)+"\n")
	if got, _ := loop.Evaluate(usbCopy(clean, cs)); got.Event.Classification.Label == "RESTRICTED" {
		t.Fatal("clean file labelled RESTRICTED")
	}
	if got, _ := loop.Evaluate(usbCopy(dirty, ds)); got.Event.Classification.Label != "RESTRICTED" {
		t.Fatalf("second file served the first file's verdict: %q", got.Event.Classification.Label)
	}
}

// DLP-7: renaming a CSV to .jpg no longer skips it.
func TestATextFileWithAnImageNameIsInspected(t *testing.T) {
	loop := newLoop(blockRestrictedOnUSB())
	path, size := writeFile(t, "holiday.jpg", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")
	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Event.Classification.Label != "RESTRICTED" {
		t.Fatalf("label = %q, want RESTRICTED", got.Event.Classification.Label)
	}
}
