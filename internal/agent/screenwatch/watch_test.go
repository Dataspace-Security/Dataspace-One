package screenwatch

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

type fakePlatform struct {
	folders []Folder
	procs   []Proc
	holders []string
	err     error
}

func (f *fakePlatform) Folders() []Folder                         { return f.folders }
func (f *fakePlatform) Processes() ([]Proc, error)                { return f.procs, nil }
func (f *fakePlatform) ScreenRecordingHolders() ([]string, error) { return f.holders, f.err }

// What was already there when the watch started is not news; a capture saved
// afterwards is a screenshot observation (read and vaultable, so not
// monitor-only), named after the tool running; a tool starting and a new
// screen-recording permission are recorded, monitor-only.
func TestTheWatchReportsNewCapturesToolsAndPermissions(t *testing.T) {
	shots := filepath.Join(t.TempDir(), "Screenshots")
	desk := filepath.Join(t.TempDir(), "Desktop")
	for _, d := range []string{shots, desk} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string) {
		if err := os.WriteFile(p, []byte("\x89PNG\r\n\x1a\nimage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(shots, "old.png"))
	pf := &fakePlatform{
		folders: []Folder{{Path: shots, User: "priya", AnyImage: true}, {Path: desk, User: "priya"}},
		procs:   []Proc{{PID: 1, Exe: "explorer.exe"}},
		holders: []string{"us.zoom.xos"},
	}
	var got []collector.Observation
	w := &Watch{Platform: pf, Emit: func(o collector.Observation) { got = append(got, o) }}
	w.Once()
	if len(got) != 0 {
		t.Fatalf("the first look reported %+v", got)
	}

	write(filepath.Join(shots, "Screenshot 2026-12-10 093000.png"))
	write(filepath.Join(desk, "holiday.png")) // not named a capture, not a dedicated folder
	write(filepath.Join(desk, "Screen Recording 2026-12-10.mov"))
	pf.procs = append(pf.procs, Proc{PID: 9, Exe: `C:\Windows\SystemApps\SnippingTool.exe`, User: "priya"})
	pf.holders = append(pf.holders, "com.obsproject.obs-studio")
	w.Once()

	byOp := map[string]collector.Observation{}
	for _, o := range got {
		if o.Channel != "screenshot" {
			t.Errorf("channel %s", o.Channel)
		}
		byOp[o.Operation] = o
	}
	if len(got) != 4 {
		t.Fatalf("%d observations: %+v", len(got), got)
	}
	if c := byOp["capture"]; filepath.Base(c.Object.Path) != "Screenshot 2026-12-10 093000.png" || c.MonitorOnly || c.Actor.User != "priya" {
		t.Errorf("capture %+v", c)
	}
	if r := byOp["recording"]; filepath.Ext(r.Object.Path) != ".mov" {
		t.Errorf("recording %+v", r)
	}
	if s := byOp["tool_started"]; !s.MonitorOnly || s.Actor.Process == "" {
		t.Errorf("tool %+v", s)
	}
	if p := byOp["capture_permission"]; p.Actor.Process != "com.obsproject.obs-studio" || !p.MonitorOnly {
		t.Errorf("permission %+v", p)
	}
	got = nil
	w.Once()
	if len(got) != 0 {
		t.Fatalf("reported twice: %+v", got)
	}
}

// Without access to the permission database the rest still works, and a
// later successful read only learns who already holds the permission.
func TestPermissionsWithoutAccess(t *testing.T) {
	pf := &fakePlatform{err: errors.New("operation not permitted")}
	var got []collector.Observation
	w := &Watch{Platform: pf, Emit: func(o collector.Observation) { got = append(got, o) }}
	w.Once()
	pf.err, pf.holders = nil, []string{"us.zoom.xos"}
	w.Once()
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestCaptureNamesAndTools(t *testing.T) {
	for name, want := range map[string]string{
		"Screenshot 2026-12-10 at 09.30.12.png": "image",
		"Screen Recording 2026-12-10.mov":       "recording",
		"Capture d’écran 2026-12-10.png":        "image", // macOS in French
		"holiday.png":                           "",
		".Screenshot.png":                       "",
		"Greenshot_2026.jpg":                    "image",
	} {
		if got := CaptureKind(name, false); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if CaptureKind("IMG_1.png", true) != "image" || CaptureKind("notes.txt", true) != "" {
		t.Error("dedicated folder")
	}
	for _, exe := range []string{"SnippingTool.exe", `C:\Program Files\ShareX\ShareX.exe`, "/usr/sbin/screencapture", "/Applications/OBS.app/Contents/MacOS/OBS"} {
		if !IsCaptureTool(exe) {
			t.Errorf("%s not a capture tool", exe)
		}
	}
	if IsCaptureTool("notepad.exe") {
		t.Error("notepad")
	}
}

func TestTheTCCDatabaseIsRead(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "TCC.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`create table access (service text, client text, auth_value integer)`,
		`insert into access values ('kTCCServiceScreenCapture', 'us.zoom.xos', 2),
			('kTCCServiceScreenCapture', 'com.denied.app', 0), ('kTCCServiceCamera', 'us.zoom.xos', 2)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	got, err := QueryHolders(db)
	if err != nil || len(got) != 1 || got[0] != "us.zoom.xos" {
		t.Fatalf("%v %v", got, err)
	}
}
