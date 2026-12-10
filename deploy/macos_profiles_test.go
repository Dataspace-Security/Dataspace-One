package deploy_test

// The macOS configuration profiles in deploy/macos/profiles are only useful if
// an MDM and macOS will parse them, and a malformed one fails far from here:
// Jamf rejects the upload, or the Mac drops the payload without saying why.
// There is no Mac here and no plutil, so they are parsed with Python's
// plistlib, which implements Apple's XML property list format, and checked
// for the keys every profile needs. Skipped without python3, except in CI.
//
// What this does not show: that macOS accepts the payloads, or that Jamf or
// Intune do. Nobody has installed these on a Mac.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browserinstall"
	"github.com/dataspace-security/dssone/internal/agent/service"
)

// checkProfiles parses every profile named on the command line and prints,
// as JSON, what the Go side checks. Run with -I so nothing in the working
// directory is imported.
const checkProfiles = `
import json, plistlib, sys
out = {}
for path in sys.argv[1:]:
    try:
        with open(path, "rb") as f:
            p = plistlib.load(f, fmt=plistlib.FMT_XML)
    except Exception as e:
        out[path] = {"error": "%s: %s" % (type(e).__name__, e)}
        continue
    out[path] = p
print(json.dumps(out, default=str))
`

type profile struct {
	Error              string           `json:"error"`
	PayloadType        string           `json:"PayloadType"`
	PayloadIdentifier  string           `json:"PayloadIdentifier"`
	PayloadUUID        string           `json:"PayloadUUID"`
	PayloadVersion     int              `json:"PayloadVersion"`
	PayloadScope       string           `json:"PayloadScope"`
	PayloadDisplayName string           `json:"PayloadDisplayName"`
	PayloadDescription string           `json:"PayloadDescription"`
	PayloadContent     []map[string]any `json:"PayloadContent"`
}

func loadProfiles(t *testing.T) map[string]profile {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("python3 is not installed: %v", err)
		}
		t.Skip("skipping: python3 not installed")
	}
	paths, err := filepath.Glob("macos/profiles/*.mobileconfig")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no profiles in deploy/macos/profiles")
	}
	out, err := exec.Command(py, append([]string{"-I", "-c", checkProfiles}, paths...)...).Output()
	if err != nil {
		t.Fatalf("python3: %v", err)
	}
	var got map[string]profile
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode python output: %v\n%s", err, out)
	}
	return got
}

var uuidRe = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)

func TestMacOSProfilesAreValidPlists(t *testing.T) {
	profiles := loadProfiles(t)
	seenUUID := map[string]string{}
	seenID := map[string]string{}
	claim := func(seen map[string]string, key, where string) {
		if prev, ok := seen[key]; ok {
			t.Errorf("%s reuses %s from %s; MDM treats equal identifiers as the same payload", where, key, prev)
		}
		seen[key] = where
	}

	for path, p := range profiles {
		if p.Error != "" {
			t.Errorf("%s does not parse as a property list: %s", path, p.Error)
			continue
		}
		if p.PayloadType != "Configuration" {
			t.Errorf("%s: top-level PayloadType is %q, want Configuration", path, p.PayloadType)
		}
		if p.PayloadScope != "System" {
			t.Errorf("%s: PayloadScope is %q; the agent is a system daemon, so System", path, p.PayloadScope)
		}
		if p.PayloadVersion != 1 || p.PayloadIdentifier == "" || p.PayloadDisplayName == "" {
			t.Errorf("%s: missing PayloadVersion 1, PayloadIdentifier or PayloadDisplayName", path)
		}
		if !uuidRe.MatchString(p.PayloadUUID) {
			t.Errorf("%s: PayloadUUID %q is not an upper-case UUID", path, p.PayloadUUID)
		}
		claim(seenUUID, p.PayloadUUID, path)
		claim(seenID, p.PayloadIdentifier, path)
		if len(p.PayloadContent) == 0 {
			t.Errorf("%s: no payloads", path)
		}
		for i, c := range p.PayloadContent {
			where := fmt.Sprintf("%s payload %d", path, i)
			for _, key := range []string{"PayloadType", "PayloadIdentifier", "PayloadUUID"} {
				if s, _ := c[key].(string); s == "" {
					t.Errorf("%s: missing %s", where, key)
				}
			}
			if v, _ := c["PayloadVersion"].(float64); v != 1 {
				t.Errorf("%s: PayloadVersion is not 1", where)
			}
			id, _ := c["PayloadUUID"].(string)
			if !uuidRe.MatchString(id) {
				t.Errorf("%s: PayloadUUID %q is not an upper-case UUID", where, id)
			}
			claim(seenUUID, id, where)
			pid, _ := c["PayloadIdentifier"].(string)
			claim(seenID, pid, where)
		}
	}
}

func payloadOfType(t *testing.T, p profile, typ string) map[string]any {
	t.Helper()
	for _, c := range p.PayloadContent {
		if c["PayloadType"] == typ {
			return c
		}
	}
	t.Fatalf("no %s payload", typ)
	return nil
}

func TestPPPCProfileNamesTheInstalledAgent(t *testing.T) {
	p, ok := loadProfiles(t)["macos/profiles/dssone-agent-pppc.mobileconfig"]
	if !ok {
		t.Fatal("deploy/macos/profiles/dssone-agent-pppc.mobileconfig is missing")
	}
	c := payloadOfType(t, p, "com.apple.TCC.configuration-profile-policy")
	services, _ := c["Services"].(map[string]any)
	fda, _ := services["SystemPolicyAllFiles"].([]any)
	if len(fda) != 1 {
		t.Fatalf("want one SystemPolicyAllFiles entry, got %d", len(fda))
	}
	e, _ := fda[0].(map[string]any)
	if e["Identifier"] != "/usr/local/bin/dssone-agent" || e["IdentifierType"] != "path" {
		t.Errorf("FDA is granted to %v (%v); the pkg installs the agent at /usr/local/bin/dssone-agent", e["Identifier"], e["IdentifierType"])
	}
	if e["Authorization"] != "Allow" {
		t.Errorf("Authorization is %v, want Allow", e["Authorization"])
	}
	req, _ := e["CodeRequirement"].(string)
	if req == "" {
		t.Error("no CodeRequirement; macOS refuses a PPPC entry without one")
	}
	// The requirement is a placeholder until the agent is signed. While it
	// is, the profile must say so where an administrator will see it.
	if strings.Contains(req, "REPLACE_WITH_TEAM_ID") &&
		!(strings.Contains(p.PayloadDescription, "PLACEHOLDER") && strings.Contains(p.PayloadDescription, "REPLACE_WITH_TEAM_ID")) {
		t.Error("the code requirement is a placeholder but the profile's description does not say so")
	}
	// The code-signing identifier, which is not the launchd label: the label
	// changed with the DSS One name, and the signing identity did not.
	if !strings.Contains(req, `identifier "`+signingIdentifier+`"`) {
		t.Errorf("the code requirement does not name the signing identifier %s", signingIdentifier)
	}
}

// signingIdentifier is the identifier the PPPC profile's code requirement
// names: the bundle identifier the macOS host app is signed with.
const signingIdentifier = "com.dataspace.dlp.agent"

func TestSystemExtensionProfileIsMarkedAsAPlaceholder(t *testing.T) {
	p, ok := loadProfiles(t)["macos/profiles/dssone-agent-system-extension.mobileconfig"]
	if !ok {
		t.Fatal("deploy/macos/profiles/dssone-agent-system-extension.mobileconfig is missing")
	}
	c := payloadOfType(t, p, "com.apple.system-extension-policy")
	types, _ := c["AllowedSystemExtensionTypes"].(map[string]any)
	if len(types) == 0 {
		t.Error("no AllowedSystemExtensionTypes")
	}
	// There is no Endpoint Security extension yet (macOS is monitor-only), so
	// this must not be mistaken for something to deploy.
	if !strings.Contains(p.PayloadDescription, "PLACEHOLDER") || !strings.Contains(p.PayloadDisplayName, "placeholder") {
		t.Error("the system extension profile is not clearly marked as a placeholder")
	}
}

func TestLoginItemsProfileMatchesTheLaunchdLabel(t *testing.T) {
	p, ok := loadProfiles(t)["macos/profiles/dssone-agent-login-items.mobileconfig"]
	if !ok {
		t.Fatal("deploy/macos/profiles/dssone-agent-login-items.mobileconfig is missing")
	}
	c := payloadOfType(t, p, "com.apple.servicemanagement")
	rules, _ := c["Rules"].([]any)
	var found bool
	for _, r := range rules {
		m, _ := r.(map[string]any)
		if m["RuleType"] == "Label" && m["RuleValue"] == service.Label {
			found = true
		}
	}
	if !found {
		t.Errorf("no Label rule for %s, the label the agent's LaunchDaemon uses", service.Label)
	}
}

// The extension profile is the only way a Mac's Chrome or Edge is told to
// install the extension, so it must name the ID the extension really has and
// the update manifest the server publishes, in both browsers' payloads.
func TestExtensionProfileForceInstallsTheRealExtension(t *testing.T) {
	p, ok := loadProfiles(t)["macos/profiles/dssone-extension.mobileconfig"]
	if !ok {
		t.Fatal("deploy/macos/profiles/dssone-extension.mobileconfig is missing")
	}
	for _, typ := range []string{"com.google.Chrome", "com.microsoft.Edge"} {
		c := payloadOfType(t, p, typ)
		list, _ := c["ExtensionInstallForcelist"].([]any)
		if len(list) != 1 {
			t.Fatalf("%s: ExtensionInstallForcelist has %d entries, want 1", typ, len(list))
		}
		entry, _ := list[0].(string)
		id, url, found := strings.Cut(entry, ";")
		if !found || id != browserinstall.ExtensionID {
			t.Errorf("%s: entry %q does not name extension %s", typ, entry, browserinstall.ExtensionID)
		}
		if !strings.HasPrefix(url, "https://") || !strings.HasSuffix(url, browserinstall.UpdatePath) {
			t.Errorf("%s: update URL %q is not https://<console>%s", typ, url, browserinstall.UpdatePath)
		}
		if strings.Contains(url, "REPLACE_WITH_CONSOLE_ORIGIN") &&
			!(strings.Contains(p.PayloadDescription, "PLACEHOLDER") && strings.Contains(p.PayloadDescription, "REPLACE_WITH_CONSOLE_ORIGIN")) {
			t.Errorf("%s: the origin is a placeholder but the profile's description does not say so", typ)
		}
	}
}
