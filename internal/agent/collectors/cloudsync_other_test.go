//go:build !windows

package collectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

// A macOS home laid out the way the clients leave it, read through the same
// code the agent runs there.
func TestAMacHomeIsReadForEveryClient(t *testing.T) {
	home := t.TempDir()
	mk := func(parts ...string) string {
		p := filepath.Join(append([]string{home}, parts...)...)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mk("Library", "CloudStorage", "OneDrive-Personal")
	mk("Library", "CloudStorage", "GoogleDrive-asha@gmail.com")
	icloud := mk("Library", "Mobile Documents", "com~apple~CloudDocs")
	dropbox := mk("Dropbox")
	info, _ := json.Marshal(map[string]any{"personal": map[string]any{"path": dropbox}, "business": map[string]any{"path": filepath.Join(home, "gone")}})
	mk(".dropbox")
	if err := os.WriteFile(filepath.Join(home, ".dropbox", "info.json"), info, 0o600); err != nil {
		t.Fatal(err)
	}

	got := map[string]SyncRoot{}
	for _, r := range syncRootsIn(home, "darwin") {
		got[r.Path] = r
	}
	if len(got) != 4 {
		t.Fatalf("roots = %+v", got)
	}
	if got[icloud].Provider != ProviderICloud || got[icloud].Account != policy.AccountPersonal {
		t.Errorf("iCloud = %+v", got[icloud])
	}
	if got[dropbox].Provider != ProviderDropbox {
		t.Errorf("Dropbox = %+v", got[dropbox])
	}
	// On Linux only Dropbox ships.
	if linux := syncRootsIn(home, "linux"); len(linux) != 1 || linux[0].Path != dropbox {
		t.Errorf("linux = %+v", linux)
	}
}
