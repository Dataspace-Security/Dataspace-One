package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Tests for the P1 patch gaps on the agent: pre/post scripts (10.4),
// diagnostics (22), Wake-on-LAN and nearest source (35), encryption (41),
// restart prompts and call detection (43). Everything runs against fakes.

// --- pre/post scripts --------------------------------------------------------

func TestPreScriptFailureStopsTheInstall(t *testing.T) {
	var ran []protocol.ScriptJob
	exit := 3
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Scripts = func(_ context.Context, job protocol.ScriptJob) protocol.ScriptResult {
			ran = append(ran, job)
			return protocol.ScriptResult{Script: &protocol.ScriptStep{ExitCode: exit, Stdout: "service busy"}}
		}
	})
	pre := &protocol.PatchScript{ScriptID: "s-1", Version: 2, Name: "stop", Shell: protocol.ShellBash, Tier: "change",
		Body: "systemctl stop x", TimeoutSeconds: 30}
	name := e.stage(func(tk *protocol.PatchTicket) { tk.PreScript = pre; tk.PostScript = pre })
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig", false)
	if err != nil || rep.State != TargetFailed || !strings.Contains(rep.Detail, "pre-install script exited 3") {
		t.Fatalf("install with a failing pre-script = %+v, %v", rep, err)
	}
	e.noInstalls()
	if len(ran) != 1 || ran[0].Body != "systemctl stop x" || ran[0].TimeoutSeconds != 30 || ran[0].Mode != protocol.ScriptModeRun {
		t.Fatalf("script jobs = %+v", ran)
	}
	st := e.item(name).State
	if st.FailureClass != "pre_script" || len(st.Scripts) != 1 || st.Scripts[0].Output != "service busy" {
		t.Fatalf("state = %+v", st)
	}

	// The failure and the script outcome reach the server on the sync.
	e.m.sync(context.Background(), e.clk.Now())
	log := e.api.syncLog()
	last := log[len(log)-1]
	var found bool
	for _, r := range last.Targets {
		if r.State == TargetFailed && r.FailureClass == "pre_script" && len(r.Scripts) == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("sync did not carry the pre-script failure: %+v", last.Targets)
	}
}

func TestPreAndPostScriptsRunAroundASuccessfulInstall(t *testing.T) {
	var phases []string
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Scripts = func(_ context.Context, job protocol.ScriptJob) protocol.ScriptResult {
			phases = append(phases, job.RunID[strings.LastIndex(job.RunID, "-")+1:])
			return protocol.ScriptResult{Script: &protocol.ScriptStep{ExitCode: 0}}
		}
	})
	ps := &protocol.PatchScript{ScriptID: "s-1", Version: 1, Shell: protocol.ShellBash, Body: "true", TimeoutSeconds: 5}
	name := e.stage(func(tk *protocol.PatchTicket) { tk.PreScript = ps; tk.PostScript = ps })
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig", false)
	if err != nil || rep.State != TargetInstalled {
		t.Fatalf("install = %+v, %v", rep, err)
	}
	if strings.Join(phases, ",") != "pre,post" {
		t.Fatalf("phases = %v", phases)
	}
	if st := e.item(name).State; len(st.Scripts) != 2 || st.FailureClass != "" {
		t.Fatalf("state = %+v", st)
	}
}

func TestATicketWithAScriptAndNoRunnerInstallsNothing(t *testing.T) {
	e := newTPEnv(t, nil)
	e.stage(func(tk *protocol.PatchTicket) {
		tk.PreScript = &protocol.PatchScript{ScriptID: "s", Version: 1, Shell: protocol.ShellBash, Body: "true"}
	})
	rep, _ := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig", false)
	if rep.State != TargetFailed {
		t.Fatalf("rep = %+v", rep)
	}
	e.noInstalls()
}

// --- Wake-on-LAN -------------------------------------------------------------

func TestWakeOnLANSendsOnlyOnItsOwnNetwork(t *testing.T) {
	pkt, err := MagicPacket("aa:bb:cc:dd:ee:ff")
	if err != nil || len(pkt) != 102 || !bytes.Equal(pkt[:6], bytes.Repeat([]byte{0xff}, 6)) ||
		!bytes.Equal(pkt[96:], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
		t.Fatalf("magic packet = %x, %v", pkt, err)
	}
	own := []protocol.PatchNIC{{MAC: "aa:bb:cc:dd:ee:01", CIDR: "10.1.2.40/24"}}
	var sent []string
	send := func(addr string, p []byte) error { sent = append(sent, addr); return nil }
	if _, err := SendWake(protocol.WakeOnLANPayload{MACs: []string{"aa:bb:cc:dd:ee:02"}, Broadcast: "10.9.9.255"}, own, send); err == nil {
		t.Fatal("a broadcast for another network must be refused")
	}
	if _, err := SendWake(protocol.WakeOnLANPayload{MACs: []string{"aa:bb:cc:dd:ee:02"}, Broadcast: "10.1.2.40"}, own, send); err == nil {
		t.Fatal("a unicast address must be refused")
	}
	if _, err := SendWake(protocol.WakeOnLANPayload{MACs: []string{"aa:bb:cc:dd:ee:02"}, Broadcast: "10.1.2.255", Port: 53}, own, send); err == nil {
		t.Fatal("only ports 7 and 9")
	}
	many := make([]string, protocol.MaxWakeMACs+1)
	for i := range many {
		many[i] = "aa:bb:cc:dd:ee:02"
	}
	if _, err := SendWake(protocol.WakeOnLANPayload{MACs: many, Broadcast: "10.1.2.255"}, own, send); err == nil {
		t.Fatal("too many addresses")
	}
	if len(sent) != 0 {
		t.Fatal("nothing should have been sent yet")
	}
	n, err := SendWake(protocol.WakeOnLANPayload{MACs: []string{"aa:bb:cc:dd:ee:02"}, Broadcast: "10.1.2.255"}, own, send)
	if err != nil || n != 1 || len(sent) != 3 || sent[0] != "10.1.2.255:9" {
		t.Fatalf("sent = %v (%d, %v)", sent, n, err)
	}
}

// --- nearest source ------------------------------------------------------------

func TestNearestSourceIsMeasuredRememberedAndTriedFirst(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	mem := NewSourceMemory(dir)
	mem.Now = func() time.Time { return now }
	probes := 0
	d := &Downloader{Sources: mem, Probe: func(_ context.Context, c sourceCand) (SourceMeasure, error) {
		probes++
		switch c.key {
		case "relay:r1":
			return SourceMeasure{LatencyMS: 2, Kbps: 80000}, nil
		case "vendor":
			return SourceMeasure{LatencyMS: 40, Kbps: 20000}, nil
		}
		return SourceMeasure{}, errors.New("unreachable")
	}}
	cands := []sourceCand{{key: "mirror"}, {key: "relay:r1"}, {key: "vendor"}}
	got := d.orderSources(context.Background(), "hq", "", cands, true)
	if got[0].key != "relay:r1" || probes != 3 {
		t.Fatalf("order = %v after %d probes", keys(got), probes)
	}
	if l := mem.Latest(); l == nil || l.Source != "relay" || l.Ref != "r1" || l.Kbps != 80000 {
		t.Fatalf("latest = %+v", l)
	}
	// Remembered on disk: a new memory reads it back without probing.
	mem2 := NewSourceMemory(dir)
	mem2.Now = mem.Now
	d.Sources = mem2
	got = d.orderSources(context.Background(), "hq", "", cands, true)
	if got[0].key != "relay:r1" || probes != 3 {
		t.Fatalf("remembered order = %v (%d probes)", keys(got), probes)
	}
	// Another site with no memory and no probing (a resume) follows the
	// server's hint.
	got = d.orderSources(context.Background(), "branch", "vendor", cands, false)
	if got[0].key != "vendor" || probes != 3 {
		t.Fatalf("hinted order = %v", keys(got))
	}
	// A day later the memory is stale and the site is measured again.
	now = now.Add(25 * time.Hour)
	d.orderSources(context.Background(), "hq", "", cands, true)
	if probes != 6 {
		t.Fatalf("stale memory was not re-measured (%d probes)", probes)
	}
}

func keys(cs []sourceCand) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.key)
	}
	return out
}

func TestWithNoMemoryTheGrantOrderStands(t *testing.T) {
	d := &Downloader{}
	cs := []sourceCand{{key: "relay:a"}, {key: "mirror"}}
	if got := d.orderSources(context.Background(), "s", "mirror", cs, true); got[0].key != "relay:a" {
		t.Fatalf("with no memory the grant order stands: %v", keys(got))
	}
}

// --- diagnostics ------------------------------------------------------------------

func TestDiagnosticsBundleHasFactsLogsAndStateAndIsSealed(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "staged")
	if err := os.MkdirAll(filepath.Join(stage, "d-1_pkg-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "d-1_pkg-1", stateFile), []byte(`{"state":"failed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "dpkg.log")
	big := strings.Repeat("x", diagLogTail+100) + "LAST LINE"
	if err := os.WriteFile(logPath, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	plain, err := BuildDiagnostics(context.Background(), DiagnosticsInput{
		GOOS: "linux", StageDir: stage, Logs: []string{logPath, filepath.Join(dir, "missing.log")},
		FreeDisk: func(string) (int64, error) { return 42 << 30, nil },
		Power:    func(context.Context) (PowerStatus, error) { return PowerStatus{OnAC: true}, nil },
		Now:      time.Unix(1700000000, 0), Request: protocol.DiagnosticsPayload{DeploymentID: "d-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	files := untar(t, plain)
	if !strings.Contains(files["facts.json"], `"free_disk_bytes": 45097156608`) || !strings.Contains(files["facts.json"], `"deployment": "d-1"`) {
		t.Fatalf("facts = %s", files["facts.json"])
	}
	if l := files["logs/dpkg.log"]; len(l) != diagLogTail || !strings.HasSuffix(l, "LAST LINE") {
		t.Fatalf("log tail = %d bytes", len(l))
	}
	if files["agent/d-1_pkg-1.json"] != `{"state":"failed"}` {
		t.Fatalf("state member = %q", files["agent/d-1_pkg-1.json"])
	}
	// The cap drops the biggest member and says so. Random bytes do not
	// compress.
	noise := make([]byte, 8<<10)
	_, _ = rand.Read(noise)
	if err := os.WriteFile(logPath, noise, 0o600); err != nil {
		t.Fatal(err)
	}
	small, err := BuildDiagnostics(context.Background(), DiagnosticsInput{GOOS: "linux", Logs: []string{logPath},
		Now: time.Unix(1700000000, 0), MaxBundle: 600})
	if err != nil || !strings.Contains(untar(t, small)["facts.json"], "logs/dpkg.log") {
		t.Fatalf("capped bundle = %v", err)
	}
	pub, priv, _ := protocol.NewSealKey()
	sealed, _ := protocol.SealTo(pub, plain)
	back, err := protocol.OpenSealed(pub, priv, sealed)
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatal("seal round trip")
	}
}

func untar(t *testing.T, b []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		out[h.Name] = string(data)
	}
}

// --- encryption ----------------------------------------------------------------------

const blFixture = `[{"MountPoint":"C:","VolumeStatus":"FullyEncrypted","ProtectionStatus":"On","Protectors":[` +
	`{"Id":"{AAA}","Type":"Tpm","Password":""},` +
	`{"Id":"{BBB}","Type":"RecoveryPassword","Password":"111111-222222-333333-444444-555555-666666-777777-888888"}]},` +
	`{"MountPoint":"D:","VolumeStatus":"FullyDecrypted","ProtectionStatus":"Off","Protectors":[]}]`

func TestParseEncryptionOutputs(t *testing.T) {
	vols, secrets, err := ParseBitLockerVolumes([]byte(blFixture))
	if err != nil || len(vols) != 2 || vols[0].Encrypted != "on" || vols[1].Encrypted != "off" || len(vols[0].Protectors) != 2 {
		t.Fatalf("volumes = %+v, %v", vols, err)
	}
	if len(secrets) != 1 || secrets[0].ProtectorID != "{BBB}" || secrets[0].Volume != "C:" {
		t.Fatalf("secrets = %+v", secrets)
	}
	luks, rootEnc, rootFound, err := ParseLsblk([]byte(`{"blockdevices":[{"name":"nvme0n1","path":"/dev/nvme0n1","type":"disk","fstype":null,"mountpoint":null,"children":[
		{"name":"nvme0n1p1","path":"/dev/nvme0n1p1","type":"part","fstype":"vfat","mountpoint":"/boot/efi"},
		{"name":"nvme0n1p3","path":"/dev/nvme0n1p3","type":"part","fstype":"crypto_LUKS","mountpoint":null,"children":[
			{"name":"root","path":"/dev/mapper/root","type":"crypt","fstype":"ext4","mountpoint":"/"}]}]}]}`))
	if err != nil || len(luks) != 1 || luks[0] != "/dev/nvme0n1p3" || !rootEnc || !rootFound {
		t.Fatalf("lsblk = %v %v %v %v", luks, rootEnc, rootFound, err)
	}
	v, slots := ParseLuksDump("LUKS header information\nVersion:       \t2\nKeyslots:\n  0: luks2\n\tKey:        512 bits\n  1: luks2\nTokens:\n")
	if v != 2 || len(slots) != 2 || slots[1] != 1 {
		t.Fatalf("luks2 = %d %v", v, slots)
	}
	v, slots = ParseLuksDump("Version:       \t1\nKey Slot 0: ENABLED\nKey Slot 1: DISABLED\nKey Slot 2: ENABLED\n")
	if v != 1 || len(slots) != 2 || slots[1] != 2 {
		t.Fatalf("luks1 = %d %v", v, slots)
	}
	if ParseFdesetupStatus("FileVault is On.") != "on" || ParseFdesetupStatus("FileVault is Off.") != "off" || ParseFdesetupStatus("?") != "unknown" {
		t.Fatal("fdesetup status")
	}
}

func TestEncryptionEscrowSealsAndEnableNeedsTheEscrowedProtector(t *testing.T) {
	var ran []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, strings.Join(args, " "))
		return []byte(blFixture), nil
	}
	plat := NewEncryptionPlatform("windows", run)
	pub, priv, _ := protocol.NewSealKey()
	res, err := HandleEncryption(context.Background(), plat, protocol.EncryptionPayload{Step: protocol.EncryptionEscrow, PublicKey: pub})
	if err != nil || len(res.Sealed) == 0 || len(res.Volumes) != 2 {
		t.Fatalf("escrow = %+v, %v", res, err)
	}
	if bytes.Contains(res.Sealed, []byte("111111")) {
		t.Fatal("the recovery password left the machine in the clear")
	}
	plain, err := protocol.OpenSealed(pub, priv, res.Sealed)
	var secrets []protocol.EncryptionSecret
	if err != nil || json.Unmarshal(plain, &secrets) != nil || secrets[0].ProtectorID != "{BBB}" {
		t.Fatalf("sealed secrets = %s, %v", plain, err)
	}
	ran = nil
	if _, err := HandleEncryption(context.Background(), plat, protocol.EncryptionPayload{Step: protocol.EncryptionEnableStart, ProtectorID: "{ZZZ}"}); err == nil {
		t.Fatal("enable must refuse when the escrowed protector is not on the machine")
	}
	for _, r := range ran {
		if strings.Contains(r, "Enable-BitLocker") {
			t.Fatal("Enable-BitLocker ran without the escrowed protector")
		}
	}
	res, err = HandleEncryption(context.Background(), plat, protocol.EncryptionPayload{Step: protocol.EncryptionEnableStart, ProtectorID: "{BBB}"})
	if err != nil || !res.Started {
		t.Fatalf("enable = %+v, %v", res, err)
	}
	if _, err := HandleEncryption(context.Background(), NewEncryptionPlatform("linux", run), protocol.EncryptionPayload{Step: protocol.EncryptionEnablePrepare, PublicKey: pub}); !errors.Is(err, ErrEncryptionUnsupported) {
		t.Fatalf("enable on Linux = %v", err)
	}
}

// --- restart prompts and call detection ------------------------------------------

type fakeSession struct {
	code int
	out  string
	argv [][]string
}

func (f *fakeSession) run(_ context.Context, _ SessionUser, argv ...string) (string, int, error) {
	f.argv = append(f.argv, argv)
	return f.out, f.code, nil
}

func TestSessionPromptOnMacAndLinux(t *testing.T) {
	pr := Prompt{Title: "Restart needed", Message: `Updates need a "restart".`, CanDefer: true}
	users := func() []SessionUser { return []SessionUser{{User: "ada", UID: 501}} }

	mac := &fakeSession{out: "button returned:Restart now, gave up:false"}
	p := SessionPrompter{GOOS: "darwin", Sessions: users, Run: mac.run, Timeout: time.Minute}
	if c, err := p.Ask(context.Background(), pr); err != nil || c != InstallNow {
		t.Fatalf("mac restart now = %v, %v", c, err)
	}
	script := mac.argv[0][2]
	if !strings.Contains(script, `\"restart\"`) || !strings.Contains(script, "giving up after 60") || !strings.Contains(script, `"Later"`) {
		t.Fatalf("osascript = %s", script)
	}
	mac.out = "button returned:Later, gave up:false"
	if c, _ := p.Ask(context.Background(), pr); c != Defer {
		t.Fatal("Later is a deferral")
	}
	mac.out = "button returned:Later, gave up:true"
	if c, _ := p.Ask(context.Background(), pr); c != NoAnswer {
		t.Fatal("a dialog that gave up is no answer")
	}

	for _, c := range []struct {
		tool string
		code int
		want Choice
	}{{"zenity", 0, InstallNow}, {"zenity", 1, Defer}, {"zenity", 5, NoAnswer}, {"kdialog", 0, InstallNow},
		{"kdialog", 1, Defer}, {"notify-send", 0, NoAnswer}, {"", 0, NoAnswer}} {
		fs := &fakeSession{code: c.code}
		lp := SessionPrompter{GOOS: "linux", Sessions: users, Run: fs.run, Has: func(n string) bool { return n == c.tool }}
		got, err := lp.Ask(context.Background(), pr)
		if err != nil || got != c.want {
			t.Errorf("%s exit %d = %v, %v; want %v", c.tool, c.code, got, err, c.want)
		}
		if c.tool != "" && (len(fs.argv) != 1 || fs.argv[0][0] != c.tool) {
			t.Errorf("%s: ran %v", c.tool, fs.argv)
		}
		if c.tool == "" && len(fs.argv) != 0 {
			t.Error("with no prompt program nothing runs")
		}
	}
	none := SessionPrompter{GOOS: "linux", Sessions: func() []SessionUser { return nil }, Run: (&fakeSession{}).run}
	if c, err := none.Ask(context.Background(), pr); c != NoAnswer || err != nil {
		t.Fatal("nobody signed in is no answer")
	}
}

func TestCallAndPresentationDetection(t *testing.T) {
	pmset := `Assertion status system-wide:
   PreventUserIdleDisplaySleep    1
Listed by owning process:
   pid 88(coreaudiod): [0x0001] 00:01:00 PreventUserIdleSystemSleep named: "audio"
   pid 512(zoom.us): [0x0000a] 00:12:03 PreventUserIdleDisplaySleep named: "zoom.us is in a meeting"
`
	if busy, why := ParsePmsetAssertions(pmset); !busy || !strings.Contains(why, "zoom.us") {
		t.Fatalf("pmset = %v %q", busy, why)
	}
	if busy, _ := ParsePmsetAssertions("   pid 9(Music): [0x1] 00:01:00 PreventUserIdleDisplaySleep named: \"x\"\n"); busy {
		t.Fatal("a music player is not a call")
	}
	inh := `{"type":"a(ssssuu)","data":[[["sleep","NetworkManager","","delay",0,800],
		["idle","Zoom","in a meeting","block",1000,4242]]]}`
	if busy, why := ParseInhibitors([]byte(inh)); !busy || !strings.Contains(why, "Zoom") {
		t.Fatalf("inhibitors = %v %q", busy, why)
	}
	if busy, _ := ParseInhibitors([]byte(`{"data":[[["idle","Totem","Playing video","block",1000,1]]]}`)); busy {
		t.Fatal("a video player is not a call")
	}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	until, since := busyHold(true, time.Time{}, now)
	if !until.Equal(now.Add(busyRecheck)) || !since.Equal(now) {
		t.Fatalf("first hold = %s %s", until, since)
	}
	if until, _ := busyHold(true, now.Add(-maxBusyHold), now); !until.IsZero() {
		t.Fatal("a hold ends after maxBusyHold")
	}
	if until, since := busyHold(false, now.Add(-time.Hour), now); !until.IsZero() || !since.IsZero() {
		t.Fatal("not busy: go ahead and forget the hold")
	}
}

func TestRestartWaitsForACall(t *testing.T) {
	busy := true
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Busy = func(context.Context) (bool, string) { return busy, "in a meeting" }
	})
	e.m.setRebootPolicy(&protocol.PatchRebootPolicy{Mode: protocol.RebootModeWindow})
	e.m.noteRebootPending()
	e.m.rebootPass(context.Background())
	if _, _, reboots := e.plat.counts(); reboots != 0 {
		t.Fatal("restarted during a call")
	}
	s := e.m.loadReboot()
	if s.BusyUntil.IsZero() || s.Deferrals != 0 {
		t.Fatalf("hold = %+v", s)
	}
	busy = false
	e.clk.Set(e.clk.Now().Add(busyRecheck + time.Minute))
	e.m.rebootPass(context.Background())
	if _, _, reboots := e.plat.counts(); reboots != 1 {
		t.Fatal("the restart should go ahead once the call ends")
	}
}
