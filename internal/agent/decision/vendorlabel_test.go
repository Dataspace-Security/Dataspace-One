package decision_test

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
)

// R8: a Word file Purview labelled, whose label the tenant mapped to
// RESTRICTED, is blocked by a policy on RESTRICTED with nothing in the text
// for a detector to find.
func TestMappedPurviewLabelRaisesTheLabel(t *testing.T) {
	const id = "1f2e3d4c-5b6a-4789-90ab-cdef01234567"
	b := blockRestrictedOnUSB()
	b.VendorLabels = []detection.VendorLabel{{Vendor: "purview", ID: id, Label: "RESTRICTED"}}
	loop := newLoop(b)

	path := filepath.Join(t.TempDir(), "board-minutes.docx")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("word/document.xml")
	w.Write([]byte(`<w:document><w:body><w:p><w:r><w:t>Minutes.</w:t></w:r></w:p></w:body></w:document>`))
	w, _ = zw.Create("docProps/custom.xml")
	w.Write([]byte(`<Properties><property name="MSIP_Label_` + id + `_Enabled"><vt:lpwstr>true</vt:lpwstr></property></Properties>`))
	zw.Close()
	f.Close()
	st, _ := os.Stat(path)

	got, err := loop.Evaluate(usbCopy(path, st.Size()))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict != policy.Block || got.Event.Classification.Label != "RESTRICTED" {
		t.Fatalf("verdict %q label %q, want block RESTRICTED", got.Verdict, got.Event.Classification.Label)
	}
}
