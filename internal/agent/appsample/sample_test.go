package appsample

import (
	"context"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

type fakeLister struct {
	files []OpenFile
	asked []string
}

func (f *fakeLister) OpenFiles(_ context.Context, want func(string, bool) bool) ([]OpenFile, error) {
	var out []OpenFile
	for _, of := range f.files {
		f.asked = append(f.asked, of.Exe)
		if want(of.Exe, of.Remote) {
			out = append(out, of)
		}
	}
	return out, nil
}

type fakeInfo struct {
	size int64
	dir  bool
}

func (f fakeInfo) Name() string { return "x" }
func (f fakeInfo) Size() int64  { return f.size }
func (f fakeInfo) Mode() fs.FileMode {
	if f.dir {
		return fs.ModeDir
	}
	return 0
}
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.dir }
func (f fakeInfo) Sys() any           { return nil }

func statOf(sizes map[string]int64) func(string) (os.FileInfo, error) {
	return func(p string) (os.FileInfo, error) {
		if n, ok := sizes[p]; ok {
			return fakeInfo{size: n}, nil
		}
		return nil, os.ErrNotExist
	}
}

func run(t *testing.T, s *Sampler) []collector.Observation {
	t.Helper()
	var got []collector.Observation
	s.Emit = func(o collector.Observation) { got = append(got, o) }
	if err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	return got
}

// A WhatsApp read of a person's document on Windows is a messaging
// observation, monitor-only; its own profile files, an empty file and a file
// an unwatched program holds are not.
func TestWindowsMessagingReadIsRecordedNotBlocked(t *testing.T) {
	doc := `C:\Users\priya\Documents\payroll.xlsx`
	l := &fakeLister{files: []OpenFile{
		{PID: 10, Exe: `C:\Program Files\WindowsApps\WhatsApp\WhatsApp.exe`, Path: doc, User: `CORP\priya`},
		{PID: 10, Exe: `C:\Program Files\WindowsApps\WhatsApp\WhatsApp.exe`, Path: `C:\Users\priya\AppData\Local\WhatsApp\db.sqlite`},
		{PID: 10, Exe: `WhatsApp.exe`, Path: `C:\Users\priya\Documents\empty.txt`},
		{PID: 11, Exe: `C:\Windows\notepad.exe`, Path: doc},
	}}
	s := &Sampler{List: l, GOOS: "windows", Stat: statOf(map[string]int64{
		doc: 2048, `C:\Users\priya\AppData\Local\WhatsApp\db.sqlite`: 10, `C:\Users\priya\Documents\empty.txt`: 0,
	})}
	got := run(t, s)
	if len(got) != 1 {
		t.Fatalf("got %d observations: %+v", len(got), got)
	}
	o := got[0]
	if o.Channel != "messaging" || o.Operation != "upload" || o.Destination.Domain != "whatsapp" ||
		o.Destination.Kind != "external" || !o.MonitorOnly || o.Object.Path != doc || o.Object.Size != 2048 ||
		o.Actor.User != `CORP\priya` || o.Source != "appsample" {
		t.Fatalf("%+v", o)
	}
	// The same file still held open on the next sample is not a second send.
	if again := run(t, s); len(again) != 0 {
		t.Fatalf("held file reported twice: %+v", again)
	}
}

// Only the channels a policy names are reported.
func TestChannelsNotNamedAreNotSampled(t *testing.T) {
	doc := "/Users/priya/Desktop/plan.pdf"
	l := &fakeLister{files: []OpenFile{
		{PID: 1, Exe: "/Applications/Slack.app/Contents/Frameworks/Slack Helper (Renderer).app/Contents/MacOS/Slack Helper (Renderer)", Path: doc},
		{PID: 2, Exe: "/usr/libexec/sharingd", Path: doc},
		{PID: 3, Exe: "/Applications/FileZilla.app/Contents/MacOS/filezilla", Path: doc},
	}}
	s := &Sampler{List: l, GOOS: "darwin", Stat: statOf(map[string]int64{doc: 9}),
		Channels: func() map[string]bool { return map[string]bool{"bluetooth": true, "file_transfer": true} }}
	got := run(t, s)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, o := range got {
		switch o.Channel {
		case "bluetooth":
			if o.Destination.Domain != "airdrop" || o.Operation != "send" || o.Destination.Kind != "personal" {
				t.Errorf("%+v", o)
			}
		case "file_transfer":
			if o.Destination.Domain != "ftp" {
				t.Errorf("%+v", o)
			}
		default:
			t.Errorf("unnamed channel %s reported", o.Channel)
		}
	}
}

// On a Remote Desktop host, Explorer copying to the client's drive is an
// rdp copy whose content is the local file of the same name; outside a
// remote session the same handle is nothing.
func TestCopyToTheRemoteDesktopClientDrive(t *testing.T) {
	src := `C:\Users\priya\Documents\customers.csv`
	dst := `\\tsclient\C\Users\me\Desktop\customers.csv`
	l := &fakeLister{files: []OpenFile{
		{PID: 7, Exe: `C:\Windows\explorer.exe`, Path: src, Remote: true, User: "priya"},
		{PID: 7, Exe: `C:\Windows\explorer.exe`, Path: dst, Remote: true, User: "priya"},
		{PID: 8, Exe: `C:\Windows\explorer.exe`, Path: dst, Remote: false},
	}}
	s := &Sampler{List: l, GOOS: "windows", Stat: statOf(map[string]int64{src: 300})}
	got := run(t, s)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	o := got[0]
	if o.Channel != "rdp" || o.Operation != "file_copy" || o.Object.Path != src || o.Destination.Path != dst || !o.MonitorOnly {
		t.Fatalf("%+v", o)
	}
}

func TestPersonsFolders(t *testing.T) {
	for _, c := range []struct {
		goos, path string
		want       bool
	}{
		{"windows", `C:\Users\priya\Desktop\a.pdf`, true},
		{"windows", `\\?\C:\Users\priya\OneDrive\b.docx`, true},
		{"windows", `C:\Users\priya\AppData\Roaming\Slack\x`, false},
		{"windows", `C:\Users\Public\a.pdf`, false},
		{"windows", `C:\Users\priya\.ssh\id_rsa`, false},
		{"windows", `C:\Program Files\Slack\app.asar`, false},
		{"windows", `D:\shared\a.pdf`, false},
		{"darwin", "/Users/priya/Documents/a.pdf", true},
		{"darwin", "/Users/priya/Library/Caches/x", false},
		{"darwin", "/Users/priya/.config/x", false},
		{"darwin", "/Users/Shared/x", false},
		{"darwin", "/Applications/Slack.app/x", false},
		{"linux", "/home/p/a.pdf", false},
	} {
		if got := PathWatched(c.goos, c.path); got != c.want {
			t.Errorf("%s %s: %v", c.goos, c.path, got)
		}
	}
}

func TestParsePSAndLsof(t *testing.T) {
	ps := ParsePS([]byte("  101 priya /Applications/Microsoft Teams.app/Contents/MacOS/MSTeams\n  202 root /usr/libexec/sharingd\nbad line\n"))
	if len(ps) != 2 || ps[0].Exe != "/Applications/Microsoft Teams.app/Contents/MacOS/MSTeams" || ps[0].User != "priya" || ps[1].PID != 202 {
		t.Fatalf("%+v", ps)
	}
	procs := map[int]Proc{101: ps[0]}
	out := "p101\nfcwd\ntDIR\nn/Users/priya\nftxt\ntREG\nn/Applications/Microsoft Teams.app/Contents/MacOS/MSTeams\nf23r\ntREG\nn/Users/priya/Documents/q3.xlsx\nf24u\ntIPv4\nn10.0.0.2:443\np999\nf3r\ntREG\nn/etc/hosts\n"
	files := ParseLsof([]byte(out), procs)
	if len(files) != 2 || files[0].Path != "/Users/priya/Documents/q3.xlsx" || files[0].User != "priya" || files[0].PID != 101 {
		t.Fatalf("%+v", files)
	}
}

func TestClientDrivePaths(t *testing.T) {
	for p, want := range map[string]bool{
		`\\tsclient\C\x`: true, `\\TSCLIENT\D\y`: true, `\\?\UNC\tsclient\C\z`: true,
		`\Device\RdpDr\;:1\x`: true, `\\server\share\x`: false, `C:\x`: false,
	} {
		if IsClientDrive(p) != want {
			t.Errorf("%s", p)
		}
	}
}
