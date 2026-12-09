package avinventory

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

var required = []string{`C:\Program Files\Dataspace One`, `C:\ProgramData\DSSONE`}

func windowsProbes(services map[string][2]bool, sc []SecurityCenterProduct, def DefenderState, defErr error) Probes {
	return Probes{
		Service: func(name string) (bool, bool) {
			s := services[name]
			return s[0], s[1]
		},
		SecurityCenter: func(context.Context) []SecurityCenterProduct { return sc },
		Defender:       func(context.Context) (DefenderState, error) { return def, defErr },
	}
}

func byID(ps []protocol.SecurityProduct) map[string]protocol.SecurityProduct {
	out := map[string]protocol.SecurityProduct{}
	for _, p := range ps {
		out[p.ID] = p
	}
	return out
}

func TestWindowsDefenderWithoutExclusionsIsAGap(t *testing.T) {
	p := windowsProbes(map[string][2]bool{"WinDefend": {true, true}, "CSFalconService": {true, true}},
		[]SecurityCenterProduct{{Name: "Windows Defender", On: true}, {Name: "Acme AV 9", On: false}},
		DefenderState{ExclusionPath: []string{`C:\ProgramData\DSSONE\`}, Mode: "Normal"}, nil)
	got := byID(Detect(context.Background(), p, "windows", required))
	if len(got) != 3 {
		t.Fatalf("products = %+v", got)
	}
	d := got["defender"]
	if !d.Running || d.Exclusions != protocol.ExclusionsMissing || !slices.Equal(d.Missing, []string{`C:\Program Files\Dataspace One`}) {
		t.Fatalf("defender = %+v", d)
	}
	if cs := got["crowdstrike"]; !cs.Running || cs.Exclusions != protocol.ExclusionsUnknown {
		t.Fatalf("falcon = %+v", cs)
	}
	if o := got["other"]; o.Name != "Acme AV 9" || o.Running {
		t.Fatalf("other = %+v", o)
	}
}

func TestDefenderExclusionsCoveredByParentOrWildcard(t *testing.T) {
	for _, excl := range [][]string{
		{`C:\Program Files\Dataspace One`, `c:\programdata\dssone`},
		{`C:\Program Files\`, `C:\ProgramData`},
		{`C:\Program Files\Dataspace*`, `C:\ProgramData\*`},
	} {
		st, missing := CheckDefender(DefenderState{ExclusionPath: excl, Mode: "Normal"}, required)
		if st != protocol.ExclusionsOK || missing != nil {
			t.Errorf("%v: %s %v", excl, st, missing)
		}
	}
	if Covers(`C:\Program Files\Dataspace One\dssone-agent.exe`, `C:\Program Files\Dataspace One`) {
		t.Error("a file inside the folder does not cover the folder")
	}
	if Covers(`D:\Program Files\Dataspace One`, `C:\Program Files\Dataspace One`) {
		t.Error("another drive does not cover it")
	}
}

func TestPassiveOrHiddenDefenderIsUnknown(t *testing.T) {
	if st, _ := CheckDefender(DefenderState{Mode: "Passive Mode"}, required); st != protocol.ExclusionsUnknown {
		t.Errorf("passive = %s", st)
	}
	st, err := ParseDefender([]byte(`{"ExclusionPath":["N/A: Must be an administrator to view exclusions"],"ExclusionProcess":null,"Mode":"Normal"}`))
	if err != nil || !st.Hidden {
		t.Fatalf("hidden = %+v %v", st, err)
	}
	if s, _ := CheckDefender(st, required); s != protocol.ExclusionsUnknown {
		t.Errorf("hidden = %s", s)
	}
	// Defender's status could not be read at all: unknown, never a gap.
	p := windowsProbes(map[string][2]bool{"WinDefend": {true, true}}, nil, DefenderState{}, errors.New("no"))
	if d := byID(Detect(context.Background(), p, "windows", required))["defender"]; d.Exclusions != protocol.ExclusionsUnknown {
		t.Errorf("unreadable = %+v", d)
	}
}

func TestParsePowerShellShapes(t *testing.T) {
	st, err := ParseDefender([]byte(`{"ExclusionPath":"C:\\ProgramData\\DSSONE","ExclusionProcess":null,"Mode":"Normal"}`))
	if err != nil || !slices.Equal(st.ExclusionPath, []string{`C:\ProgramData\DSSONE`}) || st.Hidden {
		t.Fatalf("one path = %+v %v", st, err)
	}
	sc := ParseSecurityCenter([]byte(`[{"displayName":"Windows Defender","productState":397568},{"displayName":"Sophos Anti-Virus","productState":262144}]`))
	if len(sc) != 2 || !sc[0].On || sc[1].On {
		t.Fatalf("security center = %+v", sc)
	}
	if one := ParseSecurityCenter([]byte(`{"displayName":"Trend Micro","productState":266256}`)); len(one) != 1 || !one[0].On {
		t.Fatalf("one product = %+v", one)
	}
}

func TestLinuxAndMacFindByPathAndDaemon(t *testing.T) {
	p := Probes{
		Exists:    func(path string) bool { return path == "/opt/CrowdStrike" || path == "/opt/sophos-spl" },
		Processes: func() map[string]bool { return map[string]bool{"falcon-sensor": true, "sophos_threat_d": true} },
	}
	got := byID(Detect(context.Background(), p, "linux", nil))
	if len(got) != 2 || !got["crowdstrike"].Running || !got["sophos"].Running {
		t.Fatalf("linux = %+v", got)
	}
	for _, g := range got {
		if g.Exclusions != protocol.ExclusionsUnknown {
			t.Errorf("%s: exclusions cannot be read on Linux: %s", g.ID, g.Exclusions)
		}
	}
	if none := Detect(context.Background(), Probes{Exists: func(string) bool { return false }, Processes: func() map[string]bool { return nil }}, "darwin", nil); none == nil || len(none) != 0 {
		t.Fatalf("nothing found must be an empty list, not nil: %#v", none)
	}
}

func TestCacheIsNilUntilTheFirstLook(t *testing.T) {
	var c Cache
	if c.Products() != nil {
		t.Fatal("not looked yet: nil")
	}
	c.Set(nil)
	if p := c.Products(); p == nil || len(p) != 0 {
		t.Fatalf("looked, found none: empty, got %#v", p)
	}
}
