//go:build darwin

package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The plist, checked by the parser that will actually read it.
//
// Everything else in this package asserts that the generated text contains what
// it should. This asserts that macOS agrees it is a property list at all, which
// is the failure that matters: launchd does not report a malformed plist, it
// ignores the file. The service then never registers and the endpoint reports
// nothing, which looks exactly like a laptop nobody turned on.
//
// darwin-only and skipped when plutil is absent, so it is a bonus on the one
// platform that can give it rather than a dependency for everyone.
func TestTheGeneratedPlistParsesAsAPropertyList(t *testing.T) {
	plutil, err := exec.LookPath("plutil")
	if err != nil {
		t.Skip("plutil not available")
	}

	for name, d := range map[string]Definition{
		"ordinary": {
			Executable: "/usr/local/bin/dssone-agent",
			DataDir:    "/Library/Application Support/Dataspace",
		},
		// The characters that break XML, in the places they really appear: a
		// volume called "R&D", a directory somebody put angle brackets in.
		"characters that need escaping": {
			Executable: "/Volumes/R&D/Dataspace One/dssone-agent",
			DataDir:    `/Library/Application Support/<Dataspace> & "co"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			body, err := d.LaunchdPlist()
			if err != nil {
				t.Fatalf("plist: %v", err)
			}

			path := filepath.Join(t.TempDir(), "agent.plist")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(plutil, "-lint", path).CombinedOutput(); err != nil {
				t.Fatalf("macOS rejects the generated plist, so launchd would ignore "+
					"it and the service would never register: %v\n%s\n---\n%s",
					err, out, body)
			}
		})
	}
}

// And the values survive the round trip rather than merely parsing. An escape
// that produced valid XML with the wrong path would pass the lint above and
// register a service pointing at a binary that is not there.
func TestThePlistPreservesThePathsThroughEscaping(t *testing.T) {
	plutil, err := exec.LookPath("plutil")
	if err != nil {
		t.Skip("plutil not available")
	}

	d := Definition{
		Executable: "/Volumes/R&D/dssone-agent",
		DataDir:    "/Library/Application Support/<Dataspace>",
	}
	body, err := d.LaunchdPlist()
	if err != nil {
		t.Fatalf("plist: %v", err)
	}
	path := filepath.Join(t.TempDir(), "agent.plist")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command(plutil, "-extract", "ProgramArguments.0", "raw", "-o", "-", path).CombinedOutput()
	if err != nil {
		t.Fatalf("extract: %v\n%s", err, out)
	}
	if got := string(out); got != d.Executable+"\n" && got != d.Executable {
		t.Fatalf("the executable came back as %q, want %q — the escaping is lossy",
			got, d.Executable)
	}
}
