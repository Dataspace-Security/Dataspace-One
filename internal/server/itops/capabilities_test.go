package itops_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/rbac"
)

func TestEveryCapabilityNamesItsOwnPermissions(t *testing.T) {
	seen := map[rbac.Permission]string{}
	for _, c := range itops.Catalogue {
		if c.Label == "" || c.Description == "" || len(c.Permissions) == 0 {
			t.Errorf("%s is incomplete: %+v", c.Name, c)
		}
		for _, p := range c.Permissions {
			if !rbac.Known(p) {
				t.Errorf("%s names unknown permission %s", c.Name, p)
			}
			if other, ok := seen[p]; ok {
				t.Errorf("%s is shared by %s and %s", p, other, c.Name)
			}
			seen[p] = c.Name
		}
		if _, ok := itops.Lookup(c.Name); !ok {
			t.Errorf("lookup %s failed", c.Name)
		}
	}
	// Every operations permission belongs to exactly one capability.
	for _, p := range rbac.Operations {
		if _, ok := seen[p]; !ok {
			t.Errorf("%s belongs to no capability", p)
		}
	}
	if _, ok := itops.Lookup("teleport"); ok {
		t.Error("an unknown capability was found")
	}
}

func TestOptionsDefaultsAndLimits(t *testing.T) {
	iso := itops.IsolationOptionsOf(nil)
	if iso.MaxHours != itops.DefaultIsolationHours || iso.AllowDNS || len(iso.Allow) != 0 {
		t.Errorf("isolation defaults = %+v", iso)
	}
	ret := itops.RetrievalOptionsOf(json.RawMessage(`{}`))
	if ret.MaxMB != itops.DefaultRetrievalMB || ret.KeepDays != itops.DefaultKeepDays || ret.NotifyEmployee {
		t.Errorf("retrieval defaults = %+v", ret)
	}

	ok := map[string]string{
		protocol.CapabilityDeviceIsolation: `{"allow":[{"host":"10.1.2.3","port":53},{"host":"10.0.0.0/24"},{"host":"login.microsoftonline.com","note":"IdP"}],"allow_dns":true,"max_hours":168}`,
		protocol.CapabilityFileRetrieval:   `{"notify_employee":true,"max_mb":100,"keep_days":30}`,
		protocol.CapabilityFIM:             `{"extra_paths":["/etc/app.conf"," /etc/app.conf ","C:\\App\\app.ini","%ProgramData%\\x"]}`,
		protocol.CapabilityRemoteConnect:   `{"require_user_consent":true}`,
		protocol.CapabilityScriptExecution: `{}`,
	}
	for name, raw := range ok {
		if _, err := itops.Normalize(name, json.RawMessage(raw)); err != nil {
			t.Errorf("%s %s: %v", name, raw, err)
		}
	}
	fim := itops.FIMOptionsOf(json.RawMessage(ok[protocol.CapabilityFIM]))
	if len(fim.ExtraPaths) != 3 {
		t.Errorf("paths not de-duplicated: %v", fim.ExtraPaths)
	}

	bad := map[string][]string{
		protocol.CapabilityDeviceIsolation: {
			`{"max_hours":169}`, `{"max_hours":-1}`, `{"surprise":1}`,
			`{"allow":[{"host":""}]}`, `{"allow":[{"host":"0.0.0.0/0"}]}`, `{"allow":[{"host":"::/0"}]}`,
			`{"allow":[{"host":"localhost"}]}`, `{"allow":[{"host":"a b.example"}]}`,
			`{"allow":[{"host":"10.0.0.1","port":70000}]}`, `[]`,
		},
		protocol.CapabilityFileRetrieval: {`{"max_mb":101}`, `{"keep_days":31}`, `{"max_mb":-5}`},
		protocol.CapabilityFIM:           {`{"extra_paths":["relative/path"]}`, `{"extra_paths":["/etc/\u0000x"]}`},
		protocol.CapabilityRemoteConnect: {`[1,2]`, `"x"`, `{"blob":"` + strings.Repeat("x", 5000) + `"}`},
		"teleport":                       {`{}`},
	}
	for name, raws := range bad {
		for _, raw := range raws {
			if _, err := itops.Normalize(name, json.RawMessage(raw)); !errors.Is(err, itops.ErrInvalidOptions) {
				t.Errorf("%s %s: err = %v, want invalid options", name, raw, err)
			}
		}
	}
	many := make([]map[string]any, itops.MaxIsolationAllow+1)
	for i := range many {
		many[i] = map[string]any{"host": "10.0.0.1"}
	}
	raw, _ := json.Marshal(map[string]any{"allow": many})
	if _, err := itops.Normalize(protocol.CapabilityDeviceIsolation, raw); err == nil {
		t.Error("too many exceptions accepted")
	}
}
