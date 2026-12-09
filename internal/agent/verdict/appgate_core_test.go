package verdict

import (
	"testing"
	"time"
)

func TestSendersAreKnownByExecutable(t *testing.T) {
	for exe, want := range map[string]string{
		"/usr/lib/bluetooth/obexd":                         "bluetooth",
		"/usr/lib/slack/slack":                             "messaging",
		"/snap/signal-desktop/1/opt/Signal/signal-desktop": "messaging",
		"/usr/bin/Telegram":                                "messaging",
		"/usr/lib/zoom/zoom (deleted)":                     "messaging",
		// The same table on Windows and macOS (the samplers).
		`C:\Windows\System32\fsquirt.exe`:                                                      "bluetooth",
		`C:\Users\p\AppData\Local\Microsoft\Teams\current\Teams.exe`:                           "messaging",
		"/Applications/Slack.app/Contents/MacOS/Slack Helper (Renderer)":                       "messaging",
		"/System/Applications/Utilities/Bluetooth File Exchange.app/x/Bluetooth File Exchange": "bluetooth",
		// Remote Desktop and file-transfer clients.
		`C:\Windows\System32\mstsc.exe`:      "rdp",
		"/usr/bin/xfreerdp":                  "rdp",
		`C:\Program Files\WinSCP\WinSCP.exe`: "file_transfer",
		"/usr/bin/sftp":                      "file_transfer",
		"/usr/bin/scp":                       "file_transfer",
		"/usr/bin/filezilla":                 "file_transfer",
	} {
		s, ok := senderOf(exe)
		if !ok || s.Channel != want {
			t.Errorf("%s: %+v %v", exe, s, ok)
		}
	}
	for _, exe := range []string{"/usr/bin/bash", "/usr/lib/firefox/firefox", "/usr/bin/nautilus", "", "/usr/bin/rsync", `C:\Windows\explorer.exe`} {
		if _, ok := senderOf(exe); ok {
			t.Errorf("%s watched", exe)
		}
	}
}

func TestOnlyPeoplesDocumentsAreDecided(t *testing.T) {
	for path, want := range map[string]bool{
		"/home/priya/Documents/payroll.xlsx":                true,
		"/home/priya/Desktop/scan 2.pdf":                    true,
		"/tmp/export.csv":                                   true,
		"/home/priya/.config/Slack/Cache/data_1":            false,
		"/home/priya/.var/app/com.slack.Slack/config/x":     false,
		"/home/priya/snap/signal-desktop/current/.config/x": false,
		"/usr/lib/slack/resources/app.asar":                 false,
		"/proc/self/status":                                 false,
		"relative/path":                                     false,
	} {
		if got := appPathWatched(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

func TestAppRequestNamesTheDestination(t *testing.T) {
	s, _ := senderOf("/usr/lib/slack/slack")
	r := appRequest(s, "/home/p/a.pdf", "/usr/lib/slack/slack", 10)
	if r.Channel != "messaging" || r.Operation != "upload" || r.DestKind != "external" || r.DestDomain != "slack" {
		t.Fatalf("%+v", r)
	}
	b, _ := senderOf("obexd")
	r = appRequest(b, "/home/p/a.pdf", "obexd", 10)
	if r.Channel != "bluetooth" || r.Operation != "send" || r.DestKind != "personal" {
		t.Fatalf("%+v", r)
	}
	if o := ObservationOf(r); o.Destination.Domain != "bluetooth" {
		t.Fatalf("observation %+v", o.Destination)
	}
}

// The prefilter answers before any decision work.
func TestPrefilterAllowsAtOnce(t *testing.T) {
	called := false
	e := NewEnforcer(EnforcerOptions{Server: newTestServer(nil, time.Second), OwnPID: 1,
		Prefilter: func(int32) bool { return false },
		Resolve:   func(int32, int32) (Request, bool) { called = true; return Request{}, true }})
	io := newFakeIO()
	e.handle(permEvent{Mask: fanOpenPerm, FD: 7, PID: 42}, io)
	if called || io.count() != 1 || !io.answers[0].allow || io.closed[7] != 1 {
		t.Fatalf("called=%v answers=%+v closed=%v", called, io.answers, io.closed)
	}
}

func TestHomesAndMountsToMark(t *testing.T) {
	homes := passwdHomes("root:x:0:0:root:/root:/bin/bash\npriya:x:1000:1000::/home/priya:/bin/bash\nsvc:x:1001:1001::/srv/svc:/usr/sbin/nologin\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\ndev:x:1002:1002::/data/dev:/bin/zsh\n")
	if len(homes) != 3 || homes[1] != "/home/priya" || homes[2] != "/data/dev" {
		t.Fatalf("homes %q", homes)
	}
	all := []mountPoint{
		{Point: "/", FSType: "ext4", Source: "/dev/nvme0n1p2"},
		{Point: "/data", FSType: "xfs", Source: "/dev/sdb1"},
		{Point: "/tmp", FSType: "tmpfs", Source: "tmpfs"},
		{Point: "/proc", FSType: "proc", Source: "proc"},
		{Point: "/media/usb", FSType: "vfat", Source: "/dev/sdc1"},
		{Point: "/home/priya/share", FSType: "cifs", Source: "//nas/x"},
	}
	got := appGateMounts(all, homes, func(dev string) bool { return dev == "/dev/sdc1" })
	if len(got) != 3 || got[0] != "/" || got[1] != "/data" || got[2] != "/tmp" {
		t.Fatalf("marked %q", got)
	}
}

func TestScreenshotsAreRecognised(t *testing.T) {
	for _, c := range []struct {
		exe, path string
		want      bool
	}{
		{"/usr/bin/flameshot", "/home/p/Pictures/2026-12-09.png", true},
		{"/usr/bin/gnome-shell", "/home/p/Pictures/Screenshots/Screenshot From 2026-12-09 10-00-00.png", true},
		{"/usr/bin/gnome-shell", "/home/p/.cache/thumbnails/large/abc.png", false},
		{"/usr/bin/spectacle", "/home/p/Pictures/notes.txt", false},
		{"/usr/bin/gimp", "/home/p/Pictures/screenshot-edit.png", false},
	} {
		if got := IsScreenshot(c.exe, c.path); got != c.want {
			t.Errorf("%s %s: %v", c.exe, c.path, got)
		}
	}
}
