package verdict

import "testing"

var testDevices = map[string]string{
	"C:": `\Device\HarddiskVolume3`,
	"E:": `\Device\HarddiskVolume1`,
	"F:": `\Device\HarddiskVolume10`,
	"Z:": `\Device\LanmanRedirector\;Z:0000000000012345\fs01\finance`,
}

func TestNTToDOSPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`\Device\HarddiskVolume3\Windows\explorer.exe`, `C:\Windows\explorer.exe`},
		// Volume1 must not claim Volume10.
		{`\Device\HarddiskVolume10\a.txt`, `F:\a.txt`},
		{`\Device\HarddiskVolume1\a.txt`, `E:\a.txt`},
		{`\device\harddiskvolume1\A.TXT`, `E:\A.TXT`},
		// A bare volume, as the driver sends in dest_volume.
		{`\Device\HarddiskVolume1`, `E:`},
		{`\Device\Mup\fs01\finance\q3.xlsx`, `\\fs01\finance\q3.xlsx`},
		{`\Device\Mup\;LanmanRedirector\;Z:0000000000012345\fs01\finance\q3.xlsx`, `\\fs01\finance\q3.xlsx`},
		// No drive letter: still openable.
		{`\Device\HarddiskVolume77\x`, `\\?\GLOBALROOT\Device\HarddiskVolume77\x`},
		// Not an NT path: untouched.
		{`C:\already\dos.txt`, `C:\already\dos.txt`},
		{``, ``},
		{`/Volumes/STICK/a`, `/Volumes/STICK/a`},
	} {
		if got := ntToDOSPath(tc.in, testDevices); got != tc.want {
			t.Errorf("ntToDOSPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestShareRoot(t *testing.T) {
	for in, want := range map[string]string{
		`\\fs01\finance\q3.xlsx`: `\\fs01\finance`,
		`\\fs01\finance`:         `\\fs01\finance`,
		`\\fs01`:                 ``,
		`\\?\GLOBALROOT\Device`:  ``,
		`\\.\pipe\x`:             ``,
		`C:\x`:                   ``,
	} {
		if got := shareRoot(in); got != want {
			t.Errorf("shareRoot(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEnrichWindows(t *testing.T) {
	account := func(sid string) string {
		if sid == "S-1-5-21-1-2-3-1001" {
			return `CORP\asha`
		}
		return ""
	}

	usb := enrichWindows(usbWrite(1), map[string]string{
		"C:": `\Device\HarddiskVolume3`, "G:": `\Device\HarddiskVolume9`,
	}, account)
	if usb.Path != `G:\payroll.xlsx` || usb.DestVolume != `G:` ||
		usb.Process != `C:\Windows\explorer.exe` || usb.User != `CORP\asha` {
		t.Errorf("usb = %+v", usb)
	}

	share := enrichWindows(Request{
		SID: "S-1-5-18", User: `kept`, DestKind: "share",
		Path: `\Device\Mup\fs01\finance\q3.xlsx`, DestVolume: `\Device\Mup`,
	}, nil, account)
	if share.Path != `\\fs01\finance\q3.xlsx` || share.DestVolume != `\\fs01\finance` || share.User != "kept" {
		t.Errorf("share = %+v", share)
	}
}

func TestEnrichUID(t *testing.T) {
	name := func(uid string) string { return map[string]string{"501": "asha"}[uid] }
	if r := enrichUID(Request{SID: "501"}, name); r.User != "asha" {
		t.Errorf("uid 501: %+v", r)
	}
	if r := enrichUID(Request{SID: "501", User: "set"}, name); r.User != "set" {
		t.Errorf("an existing user was replaced: %+v", r)
	}
	if r := enrichUID(Request{SID: "S-1-5-18"}, name); r.User != "" {
		t.Errorf("a non-numeric SID was looked up: %+v", r)
	}
	if r := enrichUID(Request{SID: "502"}, name); r.User != "" {
		t.Errorf("unknown uid: %+v", r)
	}
}
