package appcontrol

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// fakeProcs is a process table the test edits between ticks.
type fakeProcs struct{ procs []Proc }

func (f *fakeProcs) list() ([]Proc, error) { return append([]Proc(nil), f.procs...), nil }

func TestMonitorTerminatesAfterLaunchAndRecords(t *testing.T) {
	dir := t.TempDir()
	evil := filepath.Join(dir, "evil")
	_ = os.WriteFile(evil, []byte("x"), 0o755)
	m := Compile(&protocol.AppControlSettings{Mode: protocol.AppControlEnforce, Rules: []protocol.AppRule{
		{ID: "r", Match: protocol.AppMatchName, Value: "evil"}}})
	table := &fakeProcs{procs: []Proc{{PID: 10, PPID: 1, Exe: "/usr/bin/bash", Start: 1}}}
	var killed []int32
	var hits []Hit
	mon := NewMonitor(MonitorOptions{
		List: table.list, Current: func() *Matcher { return m }, Terminate: true,
		Kill:   func(pid int32) error { killed = append(killed, pid); return nil },
		Record: func(h Hit, _ int32, blocked bool) { hits = append(hits, h); _ = blocked },
	})
	if err := mon.Tick(); err != nil {
		t.Fatal(err)
	}
	table.procs = append(table.procs, Proc{PID: 11, PPID: 10, Exe: evil, Start: 2})
	_ = mon.Tick()
	_ = mon.Tick() // the same process again is not a new launch
	if len(killed) != 1 || killed[0] != 11 || len(hits) != 1 || hits[0].RuleID != "r" {
		t.Fatalf("killed=%v hits=%+v", killed, hits)
	}
	// A reused PID with a new start time is a new launch.
	table.procs[1].Start = 3
	_ = mon.Tick()
	if len(killed) != 2 {
		t.Fatalf("reused pid not handled: %v", killed)
	}
}

func TestMonitorWithoutTerminateOnlyRecords(t *testing.T) {
	m := Compile(&protocol.AppControlSettings{Mode: protocol.AppControlEnforce, Rules: []protocol.AppRule{
		{ID: "r", Match: protocol.AppMatchName, Value: "evil"}}})
	table := &fakeProcs{procs: []Proc{{PID: 11, Exe: "/x/evil"}}}
	blockedSeen := true
	mon := NewMonitor(MonitorOptions{List: table.list, Current: func() *Matcher { return m },
		Kill:   func(int32) error { t.Fatal("killed without Terminate"); return nil },
		Record: func(_ Hit, _ int32, blocked bool) { blockedSeen = blocked }})
	_ = mon.Tick()
	if blockedSeen {
		t.Fatal("a hit that was not stopped must be recorded as not blocked")
	}
}

func TestMonitorLearningPrivilegedPortable(t *testing.T) {
	dir := t.TempDir()
	dl := filepath.Join(dir, "Downloads", "tool")
	_ = os.MkdirAll(filepath.Dir(dl), 0o755)
	_ = os.WriteFile(dl, []byte("portable"), 0o755)
	learning := true
	table := &fakeProcs{procs: []Proc{
		{PID: 1, Exe: "/usr/bin/bash", User: "alice"},
		{PID: 2, PPID: 1, Exe: "/usr/bin/sudo", User: "root", Root: true},
		{PID: 3, PPID: 2, Exe: "/usr/bin/apt", User: "root", Root: true},
		{PID: 4, PPID: 1, Exe: dl, User: "alice"},
		{PID: 5, PPID: 1, Exe: `C:\Program Files\App\app.exe`, User: `PC\bob`, Elevated: true},
	}}
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	mon := NewMonitor(MonitorOptions{List: table.list, Learning: func() bool { return learning },
		Identify: func(string) Identity { return Identity{Publisher: "Contoso"} }, Now: func() time.Time { return now }})
	_ = mon.Tick()
	obs := mon.Drain()
	kinds := map[string][]protocol.LaunchObserved{}
	for _, o := range obs {
		kinds[o.Kind] = append(kinds[o.Kind], o)
	}
	if len(kinds[protocol.LaunchLearned]) != 5 {
		t.Errorf("learned = %d", len(kinds[protocol.LaunchLearned]))
	}
	for _, o := range kinds[protocol.LaunchLearned] {
		if o.Publisher != "Contoso" {
			t.Errorf("learned without identity: %+v", o)
		}
	}
	priv := kinds[protocol.LaunchPrivileged]
	if len(priv) != 2 {
		t.Fatalf("privileged = %+v", priv)
	}
	for _, p := range priv {
		if p.Path == "/usr/bin/apt" && (p.User != "alice" || p.Parent != "/usr/bin/sudo") {
			t.Errorf("sudo launch must name the person who ran sudo: %+v", p)
		}
	}
	if port := kinds[protocol.LaunchPortable]; len(port) != 1 || port[0].Path != dl || port[0].SHA256 == "" {
		t.Errorf("portable = %+v", port)
	}
	if len(mon.Drain()) != 0 {
		t.Error("drain must forget what it returned")
	}
	// Restore after a failed send.
	mon.Restore(obs)
	if len(mon.Drain()) != len(obs) {
		t.Error("restore lost observations")
	}
	learning = false
	table.procs = append(table.procs, Proc{PID: 6, Exe: "/opt/x"})
	_ = mon.Tick()
	if got := mon.Drain(); len(got) != 0 {
		t.Errorf("outside learning a plain launch is not recorded: %+v", got)
	}
}

func TestPortable(t *testing.T) {
	for exe, want := range map[string]bool{
		`C:\Users\a\Downloads\putty.exe`:            true,
		`C:\Users\a\AppData\Local\Temp\x\setup.exe`: true,
		"/media/usb/tool":                           true,
		"/Volumes/Installer/Install.app/Contents/x": true,
		"/tmp/x":                       true,
		"/usr/bin/ls":                  false,
		`C:\Program Files\App\app.exe`: false,
	} {
		if Portable(exe, nil) != want {
			t.Errorf("Portable(%q) != %v", exe, want)
		}
	}
	if !Portable(`E:\tool.exe`, func(string) bool { return true }) {
		t.Error("removable drive")
	}
}

func TestProcessParsers(t *testing.T) {
	ps := ParsePS("    1     0     0 root             /sbin/launchd\n  501     1   501 alice            /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n  77 1 0 root kernel_task\n")
	if len(ps) != 3 || ps[1].Exe != "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" || ps[1].User != "alice" || !ps[0].Root || ps[2].Exe != "" {
		t.Fatalf("ps = %+v", ps)
	}
	ppid, start, ok := ParseProcStat("1234 (a (weird) name) S 99 1234 1234 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 555 0 0")
	if !ok || ppid != 99 || start != 555 {
		t.Fatalf("stat = %d %d %v", ppid, start, ok)
	}
	p, ok := ParseESLoggerExec([]byte(`{"event":{"exec":{"target":{"ppid":42,"audit_token":{"pid":777,"euid":0},"executable":{"path":"/tmp/x"}}}}}`))
	if !ok || p.PID != 777 || p.PPID != 42 || p.Exe != "/tmp/x" || !p.Root {
		t.Fatalf("eslogger = %+v %v", p, ok)
	}
	if _, ok := ParseESLoggerExec([]byte(`{"event":{"open":{}}}`)); ok {
		t.Fatal("a non-exec event")
	}
}

func TestAdminParsers(t *testing.T) {
	got := ParseGroupFile("root:x:0:\nsudo:x:27:alice,bob\nwheel:x:10:\nusers:x:100:carol\n",
		"root:x:0:0::/root:/bin/bash\ndave:x:1001:10::/home/dave:/bin/sh\n")
	if len(got) != 3 || got[0].Account != "alice" || got[2].Account != "dave" || got[2].Group != "wheel" {
		t.Fatalf("group file = %+v", got)
	}
	mac := ParseDsclMembers("GroupMembership: root alice\n")
	if len(mac) != 1 || mac[0].Account != "alice" {
		t.Fatalf("dscl = %+v", mac)
	}
	win := ParseWindowsAdmins("PC\\Administrator\r\nCORP\\Domain Admins\r\n\r\n")
	if len(win) != 2 || win[1].Account != `PC\Administrator` {
		t.Fatalf("windows = %+v", win)
	}
}

func TestNetworkParsers(t *testing.T) {
	tcp := "  sl  local_address rem_address   st\n" +
		"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000\n" + // listen 0.0.0.0:8080
		"   1: 0500000A:D431 0600000A:1538 01 00000000:00000000\n" + // 10.0.0.5:54321 -> 10.0.0.6:5432
		"   2: 0500000A:1F90 0700000A:C000 01 00000000:00000000\n" + // inbound to 8080
		"   3: 0100007F:D432 0100007F:1538 01 00000000:00000000\n" // loopback
	l, c := summarise(ParseProcNetTCP(tcp))
	if len(l) != 1 || l[0].Port != 8080 {
		t.Fatalf("listeners = %+v", l)
	}
	if len(c) != 1 || c[0].RemoteIP != "10.0.0.6" || c[0].RemotePort != 5432 {
		t.Fatalf("connections = %+v", c)
	}
	win := "Active Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n" +
		"  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\r\n" +
		"  TCP    10.0.0.9:50000         10.0.0.20:1433         ESTABLISHED     900\r\n"
	l, c = summarise(ParseNetstat(win))
	if len(l) != 1 || l[0].Port != 445 || len(c) != 1 || c[0].RemotePort != 1433 {
		t.Fatalf("windows netstat = %+v %+v", l, c)
	}
	mac := "Active Internet connections (including servers)\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
		"tcp4       0      0  10.0.0.9.50001         10.0.0.21.443          ESTABLISHED\n" +
		"tcp46      0      0  *.22                   *.*                    LISTEN\n"
	l, c = summarise(ParseNetstat(mac))
	if len(l) != 1 || l[0].Port != 22 || len(c) != 1 || c[0].RemoteIP != "10.0.0.21" {
		t.Fatalf("mac netstat = %+v %+v", l, c)
	}
}

func TestAppLockerPolicyGeneration(t *testing.T) {
	block := &protocol.AppControlSettings{Mode: protocol.AppControlAudit, Rules: []protocol.AppRule{
		{ID: "1", Match: protocol.AppMatchPath, Value: `C:\Tools\*`},
		{ID: "2", Match: protocol.AppMatchPublisher, Value: "O=ANYDESK SOFTWARE GMBH, L=STUTTGART, C=DE"},
		{ID: "3", Match: protocol.AppMatchSHA256, Value: strings.Repeat("a", 64)},
		{ID: "4", Match: protocol.AppMatchPath, Value: "/usr/bin/nc"},
		{ID: "5", Match: protocol.AppMatchPublisher, Value: "AnyDesk"},
	}}
	p := AppLockerPolicyFor(block)
	var parsed alPolicy
	if err := xml.Unmarshal(p.XML, &parsed); err != nil {
		t.Fatalf("not XML: %v\n%s", err, p.XML)
	}
	c := parsed.Collections[0]
	if c.EnforcementMode != "AuditOnly" || c.Type != "Exe" {
		t.Fatalf("collection = %+v", c)
	}
	if len(c.PathRules) != 2 || c.PathRules[0].Path.Path != "*" || c.PathRules[0].Action != "Allow" || c.PathRules[1].Action != "Deny" {
		t.Fatalf("path rules = %+v", c.PathRules)
	}
	if len(c.PublisherRules) != 1 || c.PublisherRules[0].Action != "Deny" {
		t.Fatalf("publisher rules = %+v", c.PublisherRules)
	}
	if len(p.NotExpressed) != 2 {
		t.Fatalf("not expressed = %v", p.NotExpressed)
	}
	if !OwnsAppLockerPolicy(string(p.XML)) || !OwnsAppLockerPolicy(EmptyAppLockerPolicy) {
		t.Fatal("our own policy must be ours")
	}
	other := strings.Replace(string(p.XML), RuleNamePrefix+"Everything not denied", "Corp baseline", 1)
	if OwnsAppLockerPolicy(other) {
		t.Fatal("someone else's rule must make the policy theirs")
	}
	// Same rules, same policy: nothing is re-applied.
	if AppLockerPolicyFor(block).Hash != p.Hash {
		t.Fatal("generation is not deterministic")
	}
	block.Mode = protocol.AppControlEnforce
	if !strings.Contains(string(AppLockerPolicyFor(block).XML), `EnforcementMode="Enabled"`) {
		t.Fatal("enforce mode")
	}
	allow := AppLockerPolicyFor(&protocol.AppControlSettings{List: protocol.AppListAllow, Rules: []protocol.AppRule{
		{ID: "a", Match: protocol.AppMatchPath, Value: `C:\Apps\*`, Action: protocol.AppRuleAllow}}})
	if !strings.Contains(string(allow.XML), `%WINDIR%\*`) || !strings.Contains(string(allow.XML), `C:\Apps\*`) || strings.Contains(string(allow.XML), `Path="*" `) && !strings.Contains(string(allow.XML), sidAdmins) {
		t.Fatalf("allow list = %s", allow.XML)
	}
}

func TestWDACPolicyGeneration(t *testing.T) {
	s := &protocol.AppControlSettings{Mode: protocol.AppControlAudit, Rules: []protocol.AppRule{
		{ID: "1", Match: protocol.AppMatchPath, Value: `C:\Tools\<bad>*`},
		{ID: "2", Match: protocol.AppMatchName, Value: "nc.exe"},
	}}
	p, err := WDACPolicyFor(s, 3)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		XMLName xml.Name `xml:"SiPolicy"`
		Deny    []struct {
			FilePath string `xml:"FilePath,attr"`
		} `xml:"FileRules>Deny"`
		Rules []string `xml:"Rules>Rule>Option"`
	}
	if err := xml.Unmarshal(p.XML, &doc); err != nil {
		t.Fatalf("not XML: %v\n%s", err, p.XML)
	}
	if len(doc.Deny) != 1 || doc.Deny[0].FilePath != `C:\Tools\<bad>*` {
		t.Fatalf("deny = %+v", doc.Deny)
	}
	if !strings.Contains(strings.Join(doc.Rules, ","), "Enabled:Audit Mode") || len(p.NotExpressed) != 1 {
		t.Fatalf("rules = %v not expressed = %v", doc.Rules, p.NotExpressed)
	}
	p2, _ := WDACPolicyFor(s, 4)
	if p2.Hash != p.Hash {
		t.Fatal("the version must not change the content hash")
	}
	if _, err := WDACPolicyFor(&protocol.AppControlSettings{List: protocol.AppListAllow}, 1); err == nil {
		t.Fatal("WDAC allow lists are not generated")
	}
	if !AppLockerEdition("Enterprise") || !AppLockerEdition("ServerDatacenter") || AppLockerEdition("Professional") || AppLockerEdition("Core") {
		t.Fatal("edition check")
	}
}
