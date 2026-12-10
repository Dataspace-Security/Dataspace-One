package integrations

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shipped Zabbix templates must carry every item DSS One sends
// (store.IntegrationHealth plus dssone.ping), or Zabbix refuses the values
// and the push reports "failed". Keep this list in step with that function.
var healthKeys = []string{
	"dssone.devices.total", "dssone.devices.online", "dssone.devices.stale",
	"dssone.incidents.open", "dssone.incidents.critical",
	"dssone.siem.failing", "dssone.ticketing.failing", "dssone.integrations.failing",
	"dssone.edr.high_risk_devices", "dssone.ping",
}

func TestZabbixTemplatesCarryEveryItem(t *testing.T) {
	for _, name := range []string{"dssone_template_trapper.yaml", "dssone_template_http.yaml"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "monitoring", "zabbix", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range healthKeys {
			if !strings.Contains(string(raw), "key: "+k+"\n") {
				t.Errorf("%s has no item %s", name, k)
			}
			if !zabbixKeyRe.MatchString(k) {
				t.Errorf("%s is not a key Push accepts", k)
			}
		}
	}
}
