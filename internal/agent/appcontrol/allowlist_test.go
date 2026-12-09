package appcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func reader(body []byte) func() (io.ReadSeeker, int64, error) {
	return func() (io.ReadSeeker, int64, error) { return bytes.NewReader(body), int64(len(body)), nil }
}

func TestPublisherRulesBlockBySigner(t *testing.T) {
	m := Compile(&protocol.AppControlSettings{Mode: protocol.AppControlEnforce, Rules: []protocol.AppRule{
		{ID: "p", Match: protocol.AppMatchPublisher, Value: "AnyDesk*"},
		{ID: "t", Match: protocol.AppMatchThumbprint, Value: "ab12"},
		{ID: "team", Match: protocol.AppMatchTeamID, Value: "TEAM123456"},
		{ID: "pkg", Match: protocol.AppMatchPackage, Value: "netcat-*"},
	}})
	if !m.NeedsIdentity() {
		t.Fatal("publisher rules need the identity lookup")
	}
	cases := map[string]struct {
		id   Identity
		rule string
	}{
		"publisher":  {Identity{Publisher: "AnyDesk Software GmbH"}, "p"},
		"thumbprint": {Identity{Thumbprint: "AB12"}, "t"},
		"team":       {Identity{TeamID: "TEAM123456"}, "team"},
		"package":    {Identity{Package: "netcat-openbsd"}, "pkg"},
	}
	for name, c := range cases {
		h, hit, stop := m.Decide("/opt/x/"+name, Inputs{Identify: func(string) Identity { return c.id }})
		if !hit || !stop || h.RuleID != c.rule {
			t.Errorf("%s: hit=%v stop=%v rule=%q", name, hit, stop, h.RuleID)
		}
	}
	if _, hit, _ := m.Decide("/opt/x/y", Inputs{Identify: func(string) Identity { return Identity{Publisher: "Contoso"} }}); hit {
		t.Error("an unlisted publisher must run")
	}
	// Unknown identity never matches a publisher rule.
	if _, hit, _ := m.Decide("/opt/x/y", Inputs{}); hit {
		t.Error("no identity lookup must mean no publisher match")
	}
}

func TestAllowListStopsWhatIsNotListed(t *testing.T) {
	body := []byte("approved tool")
	sum := sha256.Sum256(body)
	m := Compile(&protocol.AppControlSettings{Mode: protocol.AppControlEnforce, List: protocol.AppListAllow, Rules: []protocol.AppRule{
		{ID: "a1", Match: protocol.AppMatchPath, Value: "/opt/approved/*", Action: protocol.AppRuleAllow},
		{ID: "a2", Match: protocol.AppMatchSHA256, Value: hex.EncodeToString(sum[:]), Action: protocol.AppRuleAllow},
		{ID: "a3", Match: protocol.AppMatchTeamID, Value: "GOODTEAM01", Action: protocol.AppRuleAllow},
		{ID: "b1", Match: protocol.AppMatchName, Value: "evil"},
	}})
	m.trusted = func(p string) bool { return strings.HasPrefix(p, "/usr/") }
	allowed := []struct {
		exe string
		in  Inputs
	}{
		{"/opt/approved/tool", Inputs{}},
		{"/home/u/tool", Inputs{Open: reader(body)}},
		{"/Applications/Good.app/Contents/MacOS/Good", Inputs{Identify: func(string) Identity { return Identity{TeamID: "GOODTEAM01"} }}},
		{"/usr/bin/ls", Inputs{}},
	}
	for _, a := range allowed {
		if h, hit, _ := m.Decide(a.exe, a.in); hit {
			t.Errorf("%s stopped: %+v", a.exe, h)
		}
	}
	h, hit, stop := m.Decide("/home/u/other", Inputs{Open: reader([]byte("other"))})
	if !hit || !stop || h.Match != MatchNotAllowed || h.SHA256 == "" {
		t.Fatalf("unlisted program: hit=%v stop=%v %+v", hit, stop, h)
	}
	// A block rule wins even on a system path.
	if h, hit, _ := m.Decide("/usr/bin/evil", Inputs{}); !hit || h.RuleID != "b1" {
		t.Fatalf("block rule on an allow list: %+v", h)
	}
}

func TestLearningAndAuditStopNothing(t *testing.T) {
	m := Compile(&protocol.AppControlSettings{Mode: protocol.AppControlAudit, List: protocol.AppListAllow})
	m.trusted = func(string) bool { return false }
	if _, hit, stop := m.Decide("/home/u/x", Inputs{}); !hit || stop {
		t.Errorf("audit: hit=%v stop=%v", hit, stop)
	}
	// Learning installs no gate: the monitor records every launch instead.
	if Compile(&protocol.AppControlSettings{Mode: protocol.AppControlLearning, List: protocol.AppListAllow,
		Rules: []protocol.AppRule{{ID: "b", Match: "name", Value: "x"}}}) != nil {
		t.Error("learning compiled to a gate")
	}
	// A block list with nothing to block installs no gate at all.
	if Compile(&protocol.AppControlSettings{Mode: protocol.AppControlEnforce, Rules: []protocol.AppRule{
		{ID: "a", Match: "name", Value: "x", Action: protocol.AppRuleAllow}}}) != nil {
		t.Error("a block list of allow rules compiled to a gate")
	}
}

func TestTemporaryAuthorizationLetsABlockedProgramRun(t *testing.T) {
	body := []byte("blocked but authorized")
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	m := Compile(&protocol.AppControlSettings{Mode: protocol.AppControlEnforce, Rules: []protocol.AppRule{
		{ID: "r1", Match: protocol.AppMatchName, Value: "tool"}}})
	byRule := func(rule, _ string) bool { return rule == "r1" }
	if h, hit, stop := m.Decide("/x/tool", Inputs{Authorized: byRule}); !hit || stop || !h.Authorized {
		t.Fatalf("rule grant: hit=%v stop=%v %+v", hit, stop, h)
	}
	byHash := func(_, sha string) bool { return sha == hexSum }
	if h, _, stop := m.Decide("/x/tool", Inputs{Open: reader(body), Authorized: byHash}); stop || !h.Authorized {
		t.Fatalf("hash grant: stop=%v %+v", stop, h)
	}
	if _, _, stop := m.Decide("/x/tool", Inputs{Open: reader([]byte("other")), Authorized: byHash}); !stop {
		t.Fatal("a grant for another executable must not apply")
	}
}

func TestWildcard(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"Contoso Ltd", "contoso ltd", true},
		{"Contoso*", "Contoso Ltd", true},
		{"*Ltd", "Contoso Ltd", true},
		{"*soft*", "Microsoft Corporation", true},
		{"Contoso", "Contoso Ltd", false},
		{"a*b*c", "axbyc", true},
		{"a*b*c", "axbyd", false},
		{"*", "", true},
	} {
		if got := Wildcard(c.p, c.s); got != c.want {
			t.Errorf("Wildcard(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

func TestSystemTrusted(t *testing.T) {
	root := func(string) bool { return true }
	notRoot := func(string) bool { return false }
	win := []string{`C:\Windows`, `C:\Program Files`}
	for _, c := range []struct {
		goos, exe string
		owned     func(string) bool
		want      bool
	}{
		{"linux", "/usr/bin/bash", root, true},
		{"linux", "/usr/bin/bash", notRoot, false},
		{"linux", "/home/u/bin/x", root, false},
		{"linux", "/usr/../home/u/x", root, false},
		{"darwin", "/usr/local/bin/x", root, false},
		{"darwin", "/System/Applications/Mail.app/Contents/MacOS/Mail", root, true},
		{"windows", `C:\Windows\System32\cmd.exe`, nil, true},
		{"windows", `c:\program files\App\app.exe`, nil, true},
		{"windows", `C:\Windows\Temp\x.exe`, nil, false},
		{"windows", `C:\Windows\System32\spool\drivers\x.exe`, nil, false},
		{"windows", `C:\Users\u\Downloads\x.exe`, nil, false},
	} {
		if got := systemTrusted(c.goos, c.exe, c.owned, win); got != c.want {
			t.Errorf("%s %s = %v", c.goos, c.exe, got)
		}
	}
}

func TestIdentityParsers(t *testing.T) {
	mac := ParseCodesign("Executable=/Applications/Zoom.app/Contents/MacOS/zoom.us\nIdentifier=us.zoom.xos\n" +
		"Authority=Developer ID Application: Zoom Video Communications, Inc. (BJ4HAAB9B3)\n" +
		"Authority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=BJ4HAAB9B3\n")
	if !mac.Signed || mac.TeamID != "BJ4HAAB9B3" || mac.Publisher != "Zoom Video Communications, Inc." {
		t.Errorf("codesign = %+v", mac)
	}
	if apple := ParseCodesign("Authority=Software Signing\nTeamIdentifier=not set\n"); apple.Publisher != "Apple" || apple.TeamID != "" {
		t.Errorf("apple = %+v", apple)
	}
	if adhoc := ParseCodesign("Signature=adhoc\nTeamIdentifier=not set\n"); adhoc.Signed {
		t.Errorf("adhoc = %+v", adhoc)
	}
	win := ParseAuthenticode("Valid\r\nCN=Zoom Video Communications, Inc., O=Zoom Video Communications, Inc., L=San Jose, S=California, C=US\r\nab12cd\r\n")
	if !win.Signed || win.Publisher != "Zoom Video Communications, Inc." || win.Thumbprint != "AB12CD" {
		t.Errorf("authenticode = %+v", win)
	}
	if bad := ParseAuthenticode("HashMismatch\nCN=X\nAB\n"); bad.Signed || bad.Publisher != "" {
		t.Errorf("a signature that does not verify names nobody: %+v", bad)
	}
	if p := ParseDpkgSearch("coreutils: /usr/bin/ls\n"); p != "coreutils" {
		t.Errorf("dpkg = %q", p)
	}
	if p := ParseDpkgSearch("libc-bin:amd64, other: /usr/bin/ldd\n"); p != "libc-bin" {
		t.Errorf("dpkg multi = %q", p)
	}
	if p := ParseDpkgSearch("dpkg-query: no path found matching pattern /opt/x\n"); p != "" {
		t.Errorf("dpkg none = %q", p)
	}
	if p, v := ParseRPMOwner("bash\tRed Hat, Inc.\n"); p != "bash" || v != "Red Hat, Inc." {
		t.Errorf("rpm = %q %q", p, v)
	}
	if p, _ := ParseRPMOwner("file /opt/x is not owned by any package\n"); p != "" {
		t.Errorf("rpm none = %q", p)
	}
	if MaintainerName("Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>") != "Ubuntu Developers" {
		t.Error("maintainer name")
	}
}
