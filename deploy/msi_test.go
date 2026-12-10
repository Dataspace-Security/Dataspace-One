package deploy_test

// The MSI hands the administrator's TOKEN, SERVER and PROXY to
// `dssone-agent install` through one ExecCommand string, and keeps TOKEN and
// PROXY out of the installer log through MsiHiddenProperties. Both are text
// in deploy/msi/dataspace-dlp-agent.wxs that nothing else reads until a real
// Windows machine runs the package, and the failures are quiet: a dropped
// -proxy means a site behind a proxy enrols nothing, and a property missing
// from MsiHiddenProperties writes a credential into a world-readable log.
// scripts/build-msi.sh checks the built package's tables, but only where
// msitools is installed; this runs everywhere `go test` does.
//
// Every deployment guide in docs/deploy/ gives these property names, so they
// are pinned here too.

import (
	"encoding/xml"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/service"
)

type wxsProperty struct {
	ID     string `xml:"Id,attr"`
	Value  string `xml:"Value,attr"`
	Secure string `xml:"Secure,attr"`
}

type wxsCustomAction struct {
	ID          string `xml:"Id,attr"`
	FileKey     string `xml:"FileKey,attr"`
	ExeCommand  string `xml:"ExeCommand,attr"`
	Execute     string `xml:"Execute,attr"`
	Impersonate string `xml:"Impersonate,attr"`
	Return      string `xml:"Return,attr"`
}

type wxsFile struct {
	ID     string `xml:"Id,attr"`
	Source string `xml:"Source,attr"`
}

type wxs struct {
	Product struct {
		Properties    []wxsProperty     `xml:"Property"`
		CustomActions []wxsCustomAction `xml:"CustomAction"`
		Files         []wxsFile         `xml:"Directory>Directory>Directory>Component>File"`
	} `xml:"Product"`
}

func readWXS(t *testing.T) wxs {
	t.Helper()
	raw, err := os.ReadFile("msi/dataspace-dlp-agent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	var w wxs
	if err := xml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("parse the wxs: %v", err)
	}
	return w
}

func customAction(t *testing.T, w wxs, id string) wxsCustomAction {
	t.Helper()
	for _, ca := range w.Product.CustomActions {
		if ca.ID == id {
			return ca
		}
	}
	t.Fatalf("no CustomAction %s in the wxs", id)
	return wxsCustomAction{}
}

func TestMSIPassesServerTokenAndProxyToInstall(t *testing.T) {
	w := readWXS(t)
	ca := customAction(t, w, "RunAgentInstall")

	args := strings.Fields(ca.ExeCommand)
	if len(args) == 0 || args[0] != "install" {
		t.Fatalf("RunAgentInstall runs %q; it must run the agent's install subcommand", ca.ExeCommand)
	}
	// Each property after its own flag, quoted, so an empty one is still an
	// argument (the agent treats a blank -server as "use the address in the
	// code") and a value cannot split into two.
	for flag, prop := range map[string]string{"-server": "SERVER", "-token": "TOKEN", "-proxy": "PROXY",
		"-extension-update-url": "EXTENSION_UPDATE_URL"} {
		want := flag + ` "[` + prop + `]"`
		if !strings.Contains(ca.ExeCommand, want) {
			t.Errorf("RunAgentInstall's ExeCommand %q does not pass %s as %s", ca.ExeCommand, prop, want)
		}
	}

	// The custom action must run the binary the package installs, elevated,
	// and fail the install when the agent fails.
	if ca.FileKey == "" {
		t.Error("RunAgentInstall has no FileKey")
	}
	var found bool
	for _, f := range w.Product.Files {
		if f.ID == ca.FileKey {
			found = true
			if f.Source != "dssone-agent.exe" {
				t.Errorf("RunAgentInstall runs %s, not dssone-agent.exe", f.Source)
			}
		}
	}
	if !found {
		t.Errorf("RunAgentInstall's FileKey %q names no File in the package", ca.FileKey)
	}
	if ca.Execute != "deferred" || ca.Impersonate != "no" {
		t.Errorf("RunAgentInstall is Execute=%q Impersonate=%q; registering a service needs deferred, not impersonated",
			ca.Execute, ca.Impersonate)
	}
	if ca.Return != "check" {
		t.Errorf("RunAgentInstall is Return=%q; a failed enrolment must fail the install (check)", ca.Return)
	}

	// The property names the guides tell administrators to set must be
	// declared, and Secure, or a managed (per-machine, elevated) install drops
	// them before the deferred action runs.
	props := map[string]wxsProperty{}
	for _, p := range w.Product.Properties {
		props[p.ID] = p
	}
	for _, name := range []string{"SERVER", "TOKEN", "PROXY", "EXTENSION_UPDATE_URL"} {
		p, ok := props[name]
		if !ok {
			t.Errorf("property %s is not declared", name)
			continue
		}
		if p.Secure != "yes" {
			t.Errorf("property %s is not Secure=\"yes\"", name)
		}
	}

	// And the flags must be ones `install` actually defines.
	src, err := os.ReadFile("../cmd/dssone-agent/main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	start := strings.Index(body, "func runInstall(")
	if start < 0 {
		t.Fatal("runInstall not found in cmd/dssone-agent/main.go")
	}
	end := strings.Index(body[start:], "\n}\n")
	install := body[start : start+end]
	for _, flag := range []string{"server", "token", "proxy", "extension-update-url"} {
		if !regexp.MustCompile(`fs\.String\("` + flag + `"`).MatchString(install) {
			t.Errorf("dssone-agent install defines no -%s flag, which the MSI passes", flag)
		}
	}
}

func TestMSIHidesTokenAndProxyFromTheLog(t *testing.T) {
	w := readWXS(t)
	var hidden string
	for _, p := range w.Product.Properties {
		if p.ID == "MsiHiddenProperties" {
			hidden = p.Value
		}
	}
	if hidden == "" {
		t.Fatal("no MsiHiddenProperties: TOKEN would be written to the world-readable installer log")
	}
	names := map[string]bool{}
	for _, n := range strings.Split(hidden, ";") {
		names[strings.TrimSpace(n)] = true
	}
	for _, want := range []string{"TOKEN", "PROXY"} {
		if !names[want] {
			t.Errorf("MsiHiddenProperties is %q; %s must be in it (a token is a credential, and a proxy URL can carry a password)", hidden, want)
		}
	}
}

func TestMSIUninstallRunsTheAgentsUninstall(t *testing.T) {
	ca := customAction(t, readWXS(t), "RunAgentUninstall")
	if args := strings.Fields(ca.ExeCommand); len(args) == 0 || args[0] != "uninstall" {
		t.Errorf("RunAgentUninstall runs %q; it must run the agent's uninstall subcommand", ca.ExeCommand)
	}
	// Tamper protection: a removal without the right uninstall code must fail
	// and roll back, so the action's exit code has to count. A machine whose
	// service is already gone, or was never protected, still uninstalls
	// because the agent returns success there (see runUninstall).
	if ca.Return != "check" {
		t.Errorf("RunAgentUninstall is Return=%q; it must be check, or a protected device can be removed without its uninstall code", ca.Return)
	}
	if !strings.Contains(ca.ExeCommand, "[UNINSTALLCODE]") {
		t.Errorf("RunAgentUninstall runs %q; it must pass UNINSTALLCODE", ca.ExeCommand)
	}
	// An upgrade removes nothing, so it needs no code and must never block.
	up := customAction(t, readWXS(t), "RunAgentUpgradeRemove")
	if up.Return != "ignore" || !strings.Contains(up.ExeCommand, "-upgrade") {
		t.Errorf("RunAgentUpgradeRemove is %q Return=%q; it must run uninstall -upgrade with Return=ignore", up.ExeCommand, up.Return)
	}
}

// A double-click on a .dssenc file runs the agent's opener (ADR 0020), and
// the enrolled-machine check is a RegistrySearch the agent's install writes
// for: wixl 0.103 aborts on the DirectorySearch that was there before.
func TestMSIRegistersEncryptedFilesAndFindsAnEnrolledMachine(t *testing.T) {
	raw, err := os.ReadFile("msi/dataspace-dlp-agent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, want := range []string{
		`Key="Software\Classes\.dssenc"`,
		`Key="Software\Classes\DataspaceOne.EncryptedFile\shell\open\command"`,
		`dssone-session.exe&quot; open &quot;%1&quot;`,
		`<File Id="dssone_session.exe" Source="dssone-session.exe"`,
		`Key="Software\Microsoft\Windows\CurrentVersion\Run" Name="DataspaceOneSession"`,
		`<ComponentRef Id="SessionAtSignIn" />`,
		`<ComponentRef Id="EncryptedFileType" />`,
		`<RegistrySearch Id="AgentEnrolled" Root="HKLM" Key="SOFTWARE\DSSONE" Name="DeviceID"`,
		// The fallback for a machine enrolled by an agent before the DSS One
		// name, whose record the new agent has not moved yet.
		`<RegistrySearch Id="AgentEnrolledLegacy" Root="HKLM" Key="SOFTWARE\Dataspace\DLP" Name="DeviceID"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("wxs lacks %s", want)
		}
	}
	if strings.Contains(src, "<DirectorySearch") {
		t.Error("wxs uses DirectorySearch, which wixl 0.103 cannot build")
	}
	agent, err := os.ReadFile("../cmd/dssone-agent/enrolmark_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(agent), "enrolledKey       = `SOFTWARE\\DSSONE`") || !strings.Contains(string(agent), `"DeviceID"`) {
		t.Error("the agent does not write the key and value the MSI searches for")
	}
	if !strings.Contains(string(agent), "legacyEnrolledKey = `SOFTWARE\\Dataspace\\DLP`") {
		t.Error("the agent does not move the legacy enrolment record the MSI falls back to")
	}
}

type wxsServiceControl struct {
	ID     string `xml:"Id,attr"`
	Name   string `xml:"Name,attr"`
	Stop   string `xml:"Stop,attr"`
	Remove string `xml:"Remove,attr"`
	Wait   string `xml:"Wait,attr"`
}

// An upgrade stops the running agent under its DSS One name before the files
// are replaced, and stops and deletes the service agents before the rename
// registered, so the old agent never runs beside the new one. Both names
// must be the ones the agent itself uses.
func TestMSIStopsTheAgentAndRemovesTheLegacyService(t *testing.T) {
	var doc struct {
		Controls []wxsServiceControl `xml:"Product>Directory>Directory>Directory>Component>ServiceControl"`
	}
	raw, err := os.ReadFile("msi/dataspace-dlp-agent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	byName := map[string]wxsServiceControl{}
	for _, c := range doc.Controls {
		byName[c.Name] = c
	}
	if c, ok := byName[service.Name]; !ok || c.Stop != "install" || c.Wait != "yes" {
		t.Errorf("no ServiceControl stops %s on install: %+v", service.Name, c)
	}
	if c, ok := byName[service.LegacyName]; !ok || c.Stop != "both" || c.Remove != "install" || c.Wait != "yes" {
		t.Errorf("no ServiceControl stops and removes the legacy %s on install: %+v", service.LegacyName, c)
	}
	src, err := os.ReadFile("../cmd/dssone-agent/service_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "const ServiceName = service.Name") {
		t.Error("the Windows service handler does not register under service.Name")
	}
}
