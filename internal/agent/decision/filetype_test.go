package decision

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// PRD 37 end to end on the endpoint: the loop names a file's real type from
// its bytes, a policy matches on it and on a disguising name, and the event
// carries both so the incident shows them.

func fileTypeBundle(sel policy.FileSel) *policy.Bundle {
	return &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, Policies: []policy.Policy{{
		ID: "ft", Version: 1, Name: "file type to USB", Enabled: true,
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{File: &sel},
		}},
		Action: policy.Action{Verdict: policy.Block},
	}}}
}

func xlsxBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"[Content_Types].xml", "xl/workbook.xml"} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte("<x/>"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fileOnUSB(t *testing.T, name string, data []byte) collector.Observation {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return collector.Observation{Channel: collector.ChannelUSB, Operation: collector.OpCreate,
		Object:      collector.Object{Path: path, Size: int64(len(data))},
		Destination: collector.Destination{Kind: "removable"}}
}

func TestASpreadsheetRenamedToAPhotoIsCaughtAsDisguised(t *testing.T) {
	disguised := true
	loop := New(staticBundle{fileTypeBundle(policy.FileSel{Disguised: &disguised})},
		Options{DeviceID: "d", Enforce: true})

	got, err := loop.Evaluate(fileOnUSB(t, "holiday.jpg", xlsxBytes(t)))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block {
		t.Fatalf("a disguised spreadsheet = %s, want block", got.Verdict)
	}
	if got.Event.Object.TrueType != "xlsx" || !got.Event.Object.Disguised {
		t.Errorf("event object = %+v, want true_type xlsx, disguised", got.Event.Object)
	}

	honest, err := loop.Evaluate(fileOnUSB(t, "budget.xlsx", xlsxBytes(t)))
	if err != nil {
		t.Fatal(err)
	}
	if honest.Verdict == policy.Block || honest.Event.Object.Disguised {
		t.Errorf("an honestly named spreadsheet = %s, disguised %v", honest.Verdict, honest.Event.Object.Disguised)
	}
	if honest.Event.Object.TrueType != "xlsx" {
		t.Errorf("true type = %q", honest.Event.Object.TrueType)
	}
}

// A program is a file the loop skips unread: nothing in it is a person's
// data. A rule on true_type exe must still see it, by its first bytes.
func TestAProgramIsSeenByItsTypeEvenThoughItsContentIsSkipped(t *testing.T) {
	exe := make([]byte, 0x80+24)
	copy(exe, "MZ")
	binary.LittleEndian.PutUint32(exe[0x3C:], 0x80)
	copy(exe[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(exe[0x80+22:], 0x0102)

	loop := New(staticBundle{fileTypeBundle(policy.FileSel{TrueTypes: []string{"exe"}})},
		Options{DeviceID: "d", Enforce: true})

	// Named as a program and named as a document: blocked either way.
	for _, name := range []string{"setup.exe", "notes.txt"} {
		got, err := loop.Evaluate(fileOnUSB(t, name, exe))
		if err != nil {
			t.Fatal(err)
		}
		if got.Verdict != policy.Block || got.Event.Object.TrueType != "exe" {
			t.Errorf("%s: verdict %s, true type %q; want block, exe", name, got.Verdict, got.Event.Object.TrueType)
		}
	}

	// With no rule on file type, a skipped file stays unread and allowed.
	plain := New(staticBundle{&policy.Bundle{Version: 1, DefaultVerdict: policy.Log}}, Options{DeviceID: "d"})
	got, err := plain.Evaluate(fileOnUSB(t, "setup.exe", exe))
	if err != nil {
		t.Fatal(err)
	}
	if got.Inspected || got.Event.Object.TrueType != "" {
		t.Errorf("a skipped file was read with no rule asking: inspected %v, type %q", got.Inspected, got.Event.Object.TrueType)
	}
}
