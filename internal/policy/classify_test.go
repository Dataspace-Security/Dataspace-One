package policy

import (
	"testing"
)

func TestContextLabelByUserGroupAndApplication(t *testing.T) {
	rules := []ClassificationRule{
		{ID: "finance", Label: "CONFIDENTIAL", Groups: []string{"g-finance"}},
		{ID: "cad", Label: "RESTRICTED", Processes: []string{"acad.exe"}},
		{ID: "both", Label: "HIGHLY_RESTRICTED", Users: []string{"cfo@corp.example"}, Processes: []string{"excel.exe"}},
		{ID: "empty-group", Label: "RESTRICTED", Groups: []string{"g-gone"}},
		{ID: "unknown-label", Label: "NOPE", Processes: []string{"notepad.exe"}},
	}
	ExpandClassificationGroups(rules, map[string][]string{"g-finance": {"ann@corp.example"}})
	b := &Bundle{ClassificationRules: rules, IdentityDomains: IdentityDomains{"corp": "corp.example"}}

	cases := []struct {
		op, user, process string
		want              string
		rule              string
	}{
		{"create", `CORP\ann`, `C:\Office\winword.exe`, "CONFIDENTIAL", "finance"},
		{"modify", "bob", `C:\Autodesk\acad.exe`, "RESTRICTED", "cad"},
		{"create", `CORP\cfo`, `C:\Office\EXCEL.EXE`, "HIGHLY_RESTRICTED", "both"},
		{"create", `CORP\bob`, `C:\Office\EXCEL.EXE`, "", ""},
		{"read", `CORP\ann`, "winword.exe", "", ""}, // not an authoring operation
		{"create", "carol", "notepad.exe", "", ""},  // unknown label assigns nothing
	}
	for _, tc := range cases {
		got, rule, ok := ContextLabel(b, tc.op, tc.user, tc.process)
		if tc.want == "" {
			if ok {
				t.Errorf("%+v: got %s", tc, got.Name)
			}
			continue
		}
		if !ok || got.Name != tc.want || rule != tc.rule {
			t.Errorf("%+v: got %v %s %v", tc, got.Name, rule, ok)
		}
	}
	// A group that expanded to nobody narrows to nobody.
	if _, _, ok := ContextLabel(&Bundle{ClassificationRules: rules[3:4]}, "create", "anyone", "x"); ok {
		t.Error("an empty group must not label everyone")
	}
}
