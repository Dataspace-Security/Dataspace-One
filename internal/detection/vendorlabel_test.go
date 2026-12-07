package detection

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func officeFile(t *testing.T, name string, parts map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for n, body := range parts {
		w, _ := zw.Create(n)
		w.Write([]byte(body))
	}
	zw.Close()
	f.Close()
	return p
}

const (
	secretID  = "1f2e3d4c-5b6a-4789-90ab-cdef01234567"
	generalID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
)

func TestPurviewLabelsAreReadFromBothOfficeParts(t *testing.T) {
	custom := `<Properties><property fmtid="{x}" pid="2" name="MSIP_Label_` + generalID + `_Enabled"><vt:lpwstr>true</vt:lpwstr></property>` +
		`<property pid="3" name="MSIP_Label_` + secretID + `_Enabled"><vt:lpwstr>false</vt:lpwstr></property></Properties>`
	p := officeFile(t, "a.docx", map[string]string{"docProps/custom.xml": custom})
	if got := PurviewLabelIDs(p); len(got) != 1 || got[0] != generalID {
		t.Fatalf("custom.xml ids = %v", got)
	}
	info := `<clbl:labelList><clbl:label id="{` + secretID + `}" enabled="1" method="Privileged" siteId="{x}"/></clbl:labelList>`
	p = officeFile(t, "b.xlsx", map[string]string{"docMetadata/LabelInfo.xml": info})
	if got := PurviewLabelIDs(p); len(got) != 1 || got[0] != secretID {
		t.Fatalf("LabelInfo ids = %v", got)
	}
}

func TestVendorLabelFloorTakesTheHighestMappedLabel(t *testing.T) {
	custom := `<property name="MSIP_Label_` + generalID + `_Enabled"><vt:lpwstr>true</vt:lpwstr></property>`
	info := `<clbl:label id="` + secretID + `" enabled="1"/>`
	p := officeFile(t, "c.pptx", map[string]string{"docProps/custom.xml": custom, "docMetadata/LabelInfo.xml": info})
	maps := []VendorLabel{
		{Vendor: "purview", ID: generalID, Label: "INTERNAL"},
		{Vendor: "purview", ID: "{" + secretID + "}", Label: "HIGHLY_RESTRICTED"},
		{Vendor: "workspace", ID: secretID, Label: "PUBLIC"},
	}
	got, ok := VendorLabelFloor(maps, p)
	if !ok || got != HighlyRestricted {
		t.Fatalf("floor = %v %v", got, ok)
	}
	if _, ok := VendorLabelFloor(maps[:0], p); ok {
		t.Fatal("floor without maps")
	}
	txt := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(txt, []byte(custom), 0o600)
	if _, ok := VendorLabelFloor(maps, txt); ok {
		t.Fatal("floor read from a non-Office file")
	}
}
