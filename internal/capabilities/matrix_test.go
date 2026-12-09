package capabilities

import (
	"flag"
	"os"
	"slices"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/ingest"
)

var update = flag.Bool("update", false, "rewrite the generated support-matrix files")

var generated = map[string]func() string{
	"../../docs/SUPPORT_MATRIX.md":                         Markdown,
	"../../web/console/src/lib/supportMatrix.generated.ts": ConsoleTS,
}

// The document and the console's levels are the table, as it is now.
func TestTheGeneratedFilesAreCurrent(t *testing.T) {
	for path, render := range generated {
		want := render()
		if *update {
			if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s is out of date with internal/capabilities; run "+
				"go test ./internal/capabilities -run TestTheGeneratedFilesAreCurrent -update", path)
		}
	}
}

// Every channel an event can carry from an agent has exactly one summary
// row, and every cell is one of the three levels.
func TestEveryChannelHasOneRow(t *testing.T) {
	seen := map[string]int{}
	for _, r := range Matrix {
		for _, l := range []Level{r.Windows, r.MacOS, r.Linux} {
			if l != Enforce && l != Monitor && l != Absent {
				t.Errorf("%s: level %q", r.Name, l)
			}
		}
		if r.Summary {
			seen[r.Channel]++
			if !ingest.KnownChannel(r.Channel) {
				t.Errorf("%s is not a channel ingest accepts", r.Channel)
			}
		} else if r.Channel != "" || r.Asks {
			t.Errorf("%s: a detail row names a channel or asks", r.Name)
		}
	}
	for _, c := range []policy.Channel{policy.USB, policy.Print, policy.Clipboard, policy.BrowserUpload,
		policy.Email, policy.CloudSync, policy.NetworkShare, policy.Archive, policy.Screenshot,
		policy.AIPrompt, policy.AIResponse, policy.FIM, policy.File, policy.CodePush,
		policy.Bluetooth, policy.Messaging, policy.RDP, policy.FileTransfer} {
		if seen[string(c)] != 1 {
			t.Errorf("channel %s has %d summary rows", c, seen[string(c)])
		}
	}
	// The honest statements this work rests on (Rule 10).
	for _, c := range []string{"bluetooth", "messaging", "file_transfer"} {
		r := row(c)
		if r.Linux != Enforce || r.Windows != Monitor || r.MacOS != Monitor {
			t.Errorf("%s: Windows and macOS sample after the fact, Linux blocks", c)
		}
	}
	if r := row("screenshot"); slices.Contains([]Level{r.Windows, r.MacOS, r.Linux}, Enforce) {
		t.Error("no system prevents a screen capture")
	}
}

func row(channel string) Row {
	for _, r := range Matrix {
		if r.Summary && r.Channel == channel {
			return r
		}
	}
	return Row{}
}
