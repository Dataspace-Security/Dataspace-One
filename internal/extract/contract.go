package extract

// EnforcementCapability describes what an endpoint OS adapter actually
// intercepts and enforces, reported to the console without overclaiming.
type EnforcementCapability struct {
	Platform          string   `json:"platform"`
	Operation         string   `json:"operation"`
	Supported         bool     `json:"supported"`
	InterceptionMode  string   `json:"interception_mode"`
	CanBlock          bool     `json:"can_block"`
	RequiresPrivilege bool     `json:"requires_privilege"`
	RequiresExtension bool     `json:"requires_extension"`
	Limitations       []string `json:"limitations,omitempty"`
	TestedVersions    []string `json:"tested_versions,omitempty"`
}
