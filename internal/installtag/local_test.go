//go:build linux || darwin

package installtag

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTheCodeIsFoundFromTheDownload(t *testing.T) {
	home := t.TempDir()
	dl := filepath.Join(home, "Downloads")
	os.MkdirAll(dl, 0o755)
	// Named with the code (a fallback when no attribute is kept).
	named := filepath.Join(dl, "dssone-agent_0.1.7-1_amd64_"+code+".deb")
	os.WriteFile(named, []byte("deb"), 0o644)
	if got := FromFile(named); got != code {
		t.Fatalf("by name: %q", got)
	}
	// Renamed, but with the browser's record of where it came from.
	plain := filepath.Join(dl, "dssone-agent_0.1.7-1_amd64 (1).deb")
	os.WriteFile(plain, []byte("deb"), 0o644)
	if err := unix.Setxattr(plain, "user.xdg.origin.url", []byte("https://one.example.com/dl/"+code+"/dssone-agent_0.1.7-1_amd64.deb"), 0); err != nil {
		t.Skipf("user xattrs not supported here: %v", err)
	}
	if got := FromFile(plain); got != code {
		t.Fatalf("by record: %q", got)
	}
	// The newest recent package wins; an old or unrelated file does not.
	os.Chtimes(named, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	old := filepath.Join(dl, "DataspaceOneAgent-0.1.0_dsone1.b2xkLWNvZGUtdGhhdC1pcy1zdGFsZQ.dmg")
	os.WriteFile(old, nil, 0o644)
	os.Chtimes(old, time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour))
	os.WriteFile(filepath.Join(dl, "holiday_dsone1.bm90LWFuLWluc3RhbGxlcg.pdf"), nil, 0o644)
	if got := ScanDownloads([]string{home}, time.Now()); got != code {
		t.Fatalf("scan: %q", got)
	}
	if got := ScanDownloads([]string{t.TempDir()}, time.Now()); got != "" && got != code {
		t.Fatalf("empty scan: %q", got)
	}
}

func TestTheDiskImageBehindAVolumeIsFound(t *testing.T) {
	plist := `<plist><dict><key>images</key><array>
<dict><key>image-path</key><string>/Users/priya/Downloads/Other.dmg</string>
<key>system-entities</key><array><dict><key>mount-point</key><string>/Volumes/Other</string></dict></array></dict>
<dict><key>image-path</key><string>/Users/priya/Downloads/DataspaceOneAgent-0.1.7 &amp; co.dmg</string>
<key>system-entities</key><array><dict><key>content-hint</key><string>Apple_HFS</string></dict>
<dict><key>mount-point</key><string>/Volumes/DSS ONE</string></dict></array></dict>
</array></dict></plist>`
	if got := ImageFor(plist, "/Volumes/DSS ONE/DataspaceOneAgent-0.1.7.pkg"); got != "/Users/priya/Downloads/DataspaceOneAgent-0.1.7 & co.dmg" {
		t.Fatalf("image %q", got)
	}
	if got := ImageFor(plist, "/Users/priya/Downloads/x.pkg"); got != "" {
		t.Fatalf("not on an image: %q", got)
	}
}
