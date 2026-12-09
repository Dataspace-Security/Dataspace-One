package api

import "testing"

// The SCIM enterprise extension's department feeds department-based
// approvers (PRD 17). Absent means "leave it alone", never "clear it".
func TestSCIMDepartmentIsReadOnlyWhenSent(t *testing.T) {
	cases := []struct {
		body    string
		dept    string
		present bool
	}{
		{`{"userName":"a@x.example"}`, "", false},
		{`{"` + scimEnterpriseSchema + `":{"manager":{"value":"m"}}}`, "", false},
		{`{"` + scimEnterpriseSchema + `":{"department":" Finance "}}`, "Finance", true},
		{`{"` + scimEnterpriseSchema + `":{"department":null}}`, "", true},
		{`{"` + scimEnterpriseSchema + `":{"department":42}}`, "", false},
	}
	for _, c := range cases {
		dept, present := scimEnterpriseDepartmentOf([]byte(c.body))
		if dept != c.dept || present != c.present {
			t.Errorf("%s: got %q %v, want %q %v", c.body, dept, present, c.dept, c.present)
		}
	}
}
