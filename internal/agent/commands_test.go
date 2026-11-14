package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// answerLabel touches no Agent field -- it only calls into internal/detection
// -- so a zero-value Agent is enough to exercise it, the same reason none of
// this needs the client/server plumbing answerCommand's dispatch and
// PostCommandResult call would require.
func TestAnswerLabelSetsAFloor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	a := &Agent{}
	payload, _ := json.Marshal(protocol.LabelPayload{Path: path, Label: "Restricted"})
	result := a.answerLabel(payload)

	if result.Error != "" {
		t.Fatalf("answerLabel returned an error: %s", result.Error)
	}
	var res protocol.LabelResult
	if err := json.Unmarshal(result.Result, &res); err != nil {
		t.Fatalf("result did not decode as LabelResult: %v", err)
	}
	if res.Label != "RESTRICTED" || res.Cleared {
		t.Errorf("result = %+v, want label RESTRICTED, not cleared", res)
	}

	got, ok := detection.LabelFloor(path)
	if !ok || got != detection.Restricted {
		t.Fatalf("sidecar on disk = %+v, ok=%v, want Restricted, true", got, ok)
	}
}

func TestAnswerLabelClearsAFloor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := detection.SetLabelFloor(path, detection.Restricted); err != nil {
		t.Fatal(err)
	}

	a := &Agent{}
	payload, _ := json.Marshal(protocol.LabelPayload{Path: path})
	result := a.answerLabel(payload)

	if result.Error != "" {
		t.Fatalf("answerLabel returned an error: %s", result.Error)
	}
	var res protocol.LabelResult
	if err := json.Unmarshal(result.Result, &res); err != nil {
		t.Fatalf("result did not decode as LabelResult: %v", err)
	}
	if !res.Cleared || res.Label != "" {
		t.Errorf("result = %+v, want cleared with no label", res)
	}

	if _, ok := detection.LabelFloor(path); ok {
		t.Error("sidecar still present on disk after a clear")
	}
}

func TestAnswerLabelRejectsAnUnknownLabelName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memo.docx")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	a := &Agent{}
	payload, _ := json.Marshal(protocol.LabelPayload{Path: path, Label: "TOP SECRET"})
	result := a.answerLabel(payload)

	if result.Error == "" {
		t.Fatal("answerLabel accepted a label name that is not one of the four built-ins")
	}
	if _, err := os.Stat(path + detection.LabelFloorExt); !os.IsNotExist(err) {
		t.Error("a rejected label name still wrote a sidecar file")
	}
}

func TestAnswerLabelRequiresAPath(t *testing.T) {
	a := &Agent{}
	payload, _ := json.Marshal(protocol.LabelPayload{Label: "RESTRICTED"})
	result := a.answerLabel(payload)

	if result.Error == "" {
		t.Fatal("answerLabel accepted an empty path")
	}
}

func TestAnswerLabelReportsAMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist.docx")

	a := &Agent{}
	payload, _ := json.Marshal(protocol.LabelPayload{Path: path, Label: "RESTRICTED"})
	result := a.answerLabel(payload)

	if result.Error == "" {
		t.Fatal("answerLabel accepted a path with no underlying file")
	}
}

func TestAnswerLabelReportsMalformedPayload(t *testing.T) {
	a := &Agent{}
	result := a.answerLabel(json.RawMessage(`not json`))

	if result.Error == "" {
		t.Fatal("answerLabel accepted a malformed payload")
	}
}
