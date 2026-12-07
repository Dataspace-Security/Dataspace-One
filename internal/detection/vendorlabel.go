package detection

import (
	"archive/zip"
	"io"
	"path/filepath"
	"regexp"
	"strings"
)

// VendorLabel maps a sensitivity label another product stamps into a file to
// one of the built-in labels (R8). Vendor is "purview" or "workspace"; ID is
// the vendor's label id; Label is a built-in label name. Carried in the
// policy bundle (policy.Bundle.VendorLabels) from the tenant's
// label_vendor_map.
//
// Only Purview labels can be read from a file: Office writes the label id
// into the document. A Google Workspace label is Drive metadata, not part of
// the file, so a workspace mapping matches nothing on disk.
type VendorLabel struct {
	Vendor string `json:"vendor"`
	ID     string `json:"id"`
	Label  string `json:"label"`
}

// officeLabelExts are the Office Open XML formats Purview labels in place.
var officeLabelExts = map[string]bool{
	".docx": true, ".docm": true, ".dotx": true,
	".xlsx": true, ".xlsm": true, ".xltx": true,
	".pptx": true, ".pptm": true, ".potx": true,
	".vsdx": true,
}

// maxLabelPart bounds how much of one metadata part is read. Both parts are
// a few hundred bytes in practice.
const maxLabelPart = 64 << 10

var (
	// docProps/custom.xml: <property name="MSIP_Label_{guid}_Enabled"><vt:lpwstr>true</vt:lpwstr>
	msipEnabledRE = regexp.MustCompile(`(?is)name="MSIP_Label_([0-9a-f-]{36})_Enabled"[^>]*>\s*<vt:lpwstr>\s*true\s*<`)
	// docMetadata/LabelInfo.xml (Office 2022+): <clbl:label id="{guid}" enabled="1" .../>
	labelInfoRE = regexp.MustCompile(`(?is)<(?:\w+:)?label\s[^>]*>`)
	attrIDRE    = regexp.MustCompile(`(?i)\bid="\{?([0-9a-f-]{36})\}?"`)
	attrOnRE    = regexp.MustCompile(`(?i)\benabled="(1|true)"`)
)

// PurviewLabelIDs reads the Microsoft Purview sensitivity-label ids applied
// to an Office file, lowercased. Nil for any other file, or one that cannot
// be read: a label that cannot be read is no label, as with the sidecar.
func PurviewLabelIDs(path string) []string {
	if !officeLabelExts[strings.ToLower(filepath.Ext(path))] {
		return nil
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer zr.Close()
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		id = strings.ToLower(id)
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, f := range zr.File {
		switch strings.ToLower(f.Name) {
		case "docprops/custom.xml":
			for _, m := range msipEnabledRE.FindAllStringSubmatch(readPart(f), -1) {
				add(m[1])
			}
		case "docmetadata/labelinfo.xml":
			for _, tag := range labelInfoRE.FindAllString(readPart(f), -1) {
				if id := attrIDRE.FindStringSubmatch(tag); id != nil && attrOnRE.MatchString(tag) {
					add(id[1])
				}
			}
		}
	}
	return out
}

func readPart(f *zip.File) string {
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, _ := io.ReadAll(io.LimitReader(rc, maxLabelPart))
	return string(b)
}

// VendorLabelFloor is the highest built-in label the tenant's vendor maps
// assign to the Purview labels on path. Like LabelFloorIn it is a floor: the
// caller raises its label to it, never lowers.
func VendorLabelFloor(maps []VendorLabel, path string) (Label, bool) {
	if len(maps) == 0 || path == "" {
		return Label{}, false
	}
	ids := PurviewLabelIDs(path)
	if len(ids) == 0 {
		return Label{}, false
	}
	var best Label
	found := false
	for _, id := range ids {
		for _, m := range maps {
			if !strings.EqualFold(m.Vendor, "purview") || !strings.EqualFold(strings.Trim(m.ID, "{}"), id) {
				continue
			}
			l, ok := ParseLabelName(m.Label)
			if ok && (!found || l.Rank > best.Rank) {
				best, found = l, true
			}
		}
	}
	return best, found
}
