package service

import (
	"strings"
	"testing"
)

// Generating the init system's definition of the agent.
//
// The failures here are all of one kind and none of them is loud: a definition
// with a wrong path, an unquoted space or an unescaped ampersand installs
// successfully and never starts. The endpoint then reports nothing, and the
// console shows a device that enrolled and went quiet -- which looks exactly
// like a laptop in a drawer.

func def() Definition {
	return Definition{
		Executable: "/usr/local/bin/dssone-agent",
		DataDir:    "/var/lib/dssone",
	}
}

// The service runs the agent with no configuration on its command line. Anything
// it needs came from enrollment and lives in the agent's own config file; a
// second copy of the server URL here is a second place for it to be wrong, and
// wrong in a way whose only symptom is silence.
func TestTheServiceRunsTheAgentWithoutRepeatingItsConfiguration(t *testing.T) {
	args := def().Args()

	if len(args) < 2 || args[1] != "run" {
		t.Fatalf("args = %v, want the run subcommand", args)
	}
	for _, a := range args {
		if strings.Contains(a, "://") {
			t.Errorf("the service command line carries a server URL (%q); it must come "+
				"from the enrolled config so there is only one copy of it", a)
		}
		if strings.Contains(strings.ToLower(a), "token") {
			t.Errorf("the service command line carries a token (%q); it is spent at "+
				"enrollment and must not persist", a)
		}
	}
}

// The data directory is explicit because the default differs by platform and by
// whether the process is running as a service. A service that resolved a
// different directory would be permanently unenrolled while looking installed.
func TestTheServiceIsToldWhichDataDirectoryToUse(t *testing.T) {
	args := def().Args()
	var found bool
	for i, a := range args {
		if a == "-data-dir" && i+1 < len(args) {
			found = args[i+1] == "/var/lib/dssone"
		}
	}
	if !found {
		t.Fatalf("args = %v, want the data directory named", args)
	}
}

// A relative path resolves against a working directory the installer does not
// control -- / for launchd, C:\Windows\system32 for the service control
// manager. It installs cleanly and then cannot start.
func TestRelativePathsAreRefused(t *testing.T) {
	for name, d := range map[string]Definition{
		"relative executable": {Executable: "dssone-agent", DataDir: "/var/lib/dlp"},
		"relative data dir":   {Executable: "/usr/local/bin/dssone-agent", DataDir: "state"},
		"both relative":       {Executable: "dssone-agent", DataDir: "state"},
	} {
		if err := d.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := d.LaunchdPlist(); err == nil {
			t.Errorf("%s: produced a plist", name)
		}
		if _, err := d.SystemdUnit(); err == nil {
			t.Errorf("%s: produced a unit", name)
		}
	}
}

func TestAnEmptyDefinitionIsRefused(t *testing.T) {
	if err := (Definition{}).Validate(); err == nil {
		t.Fatal("an empty definition was accepted")
	}
}

// --- launchd --------------------------------------------------------------

func TestThePlistRunsAtLoadAndStaysRunning(t *testing.T) {
	plist, err := def().LaunchdPlist()
	if err != nil {
		t.Fatalf("plist: %v", err)
	}

	for _, want := range []string{
		"<key>RunAtLoad</key>\n  <true/>",
		"<key>KeepAlive</key>\n  <true/>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("missing %q: an agent that crashed once would stay down, and a "+
				"machine with no protection would look the same as a healthy one\n%s",
				want, plist)
		}
	}
	if !strings.Contains(plist, "<string>"+Label+"</string>") {
		t.Errorf("the plist does not carry the label:\n%s", plist)
	}
}

// Paths on macOS contain ampersands and angle brackets more often than anyone
// expects -- a volume named "R&D", a home directory somebody renamed. An
// unescaped one produces a plist launchd refuses to parse, and the service
// silently never registers.
func TestPlistPathsAreXMLEscaped(t *testing.T) {
	d := Definition{
		Executable: "/Volumes/R&D/dssone-agent",
		DataDir:    "/Library/Application Support/<Dataspace>",
	}
	plist, err := d.LaunchdPlist()
	if err != nil {
		t.Fatalf("plist: %v", err)
	}

	if strings.Contains(plist, "R&D") {
		t.Errorf("a raw ampersand survived into the plist:\n%s", plist)
	}
	if strings.Contains(plist, "<Dataspace>") {
		t.Errorf("raw angle brackets survived into the plist:\n%s", plist)
	}
	for _, want := range []string{"R&amp;D", "&lt;Dataspace&gt;"} {
		if !strings.Contains(plist, want) {
			t.Errorf("missing %q:\n%s", want, plist)
		}
	}
}

// A path with a space needs no quoting in a plist -- each argument is its own
// <string> element. This is the counterpart to the systemd test below and exists
// because the obvious mistake is to apply one format's rules to the other.
func TestPlistArgumentsWithSpacesAreNotQuoted(t *testing.T) {
	d := Definition{
		Executable: "/Applications/Dataspace One/dssone-agent",
		DataDir:    "/Library/Application Support/Dataspace One",
	}
	plist, err := d.LaunchdPlist()
	if err != nil {
		t.Fatalf("plist: %v", err)
	}

	// Only the argument block: the XML declaration and the DOCTYPE both carry
	// quotes of their own, and the first version of this test matched those and
	// failed on correct output.
	start := strings.Index(plist, "<array>")
	end := strings.Index(plist, "</array>")
	if start < 0 || end < 0 {
		t.Fatalf("no ProgramArguments array:\n%s", plist)
	}
	args := plist[start:end]

	if strings.Contains(args, `"`) || strings.Contains(args, "&quot;") {
		t.Errorf("a plist argument was quoted; each is already its own element:\n%s", args)
	}
	if !strings.Contains(args, "<string>/Applications/Dataspace One/dssone-agent</string>") {
		t.Errorf("the spaced path was mangled:\n%s", args)
	}
}

func TestThePlistLogsSomewhereUnderTheDataDirectoryByDefault(t *testing.T) {
	plist, err := def().LaunchdPlist()
	if err != nil {
		t.Fatalf("plist: %v", err)
	}
	if !strings.Contains(plist, "/var/lib/dssone/agent.log") {
		t.Errorf("launchd captures nothing by default, so output would go nowhere:\n%s", plist)
	}
}

// --- systemd --------------------------------------------------------------

// systemd splits ExecStart on whitespace unless arguments are quoted, and the
// installed paths routinely contain spaces. Unquoted, the unit installs and then
// fails to start with an error naming a file nobody has heard of.
func TestSystemdQuotesArgumentsContainingSpaces(t *testing.T) {
	d := Definition{
		Executable: "/opt/Dataspace One/dssone-agent",
		DataDir:    "/var/lib/Dataspace One",
	}
	unit, err := d.SystemdUnit()
	if err != nil {
		t.Fatalf("unit: %v", err)
	}

	var exec string
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "ExecStart=") {
			exec = line
		}
	}
	if exec == "" {
		t.Fatalf("no ExecStart:\n%s", unit)
	}
	if !strings.Contains(exec, `"/opt/Dataspace One/dssone-agent"`) {
		t.Errorf("the spaced executable is not quoted, so systemd reads it as two "+
			"arguments: %s", exec)
	}
	if !strings.Contains(exec, `"/var/lib/Dataspace One"`) {
		t.Errorf("the spaced data directory is not quoted: %s", exec)
	}
}

// And a path with no space is left alone, or every unit file becomes unreadable
// for no reason.
func TestSystemdLeavesOrdinaryPathsUnquoted(t *testing.T) {
	unit, err := def().SystemdUnit()
	if err != nil {
		t.Fatalf("unit: %v", err)
	}
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/dssone-agent run -data-dir /var/lib/dssone") {
		t.Errorf("an ordinary path was quoted or reordered:\n%s", unit)
	}
}

func TestSystemdRestartsTheAgentAndConfinesIt(t *testing.T) {
	unit, err := def().SystemdUnit()
	if err != nil {
		t.Fatalf("unit: %v", err)
	}
	for _, want := range []string{
		"Restart=always",
		"WantedBy=multi-user.target",
		"ProtectSystem=strict",
		"ReadWritePaths=/var/lib/dssone",
		"RuntimeDirectory=dssone",
		"RuntimeDirectoryMode=0755",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("missing %q:\n%s", want, unit)
		}
	}
}

// ProtectSystem=strict makes the whole filesystem read-only, so without the data
// directory listed the agent cannot write its spool -- and the failure is at
// runtime, not at install.
func TestTheDataDirectoryStaysWritableUnderProtectSystem(t *testing.T) {
	d := Definition{Executable: "/usr/local/bin/dssone-agent", DataDir: "/srv/dlp-state"}
	unit, err := d.SystemdUnit()
	if err != nil {
		t.Fatalf("unit: %v", err)
	}
	if !strings.Contains(unit, "ReadWritePaths=/srv/dlp-state") {
		t.Fatalf("ProtectSystem=strict is set without the data directory writable, so "+
			"the agent cannot write its spool:\n%s", unit)
	}
}

// An agent installed by hand (`dssone-agent install` from /usr/local/bin or
// /opt) updates itself by writing beside its own binary, which
// ProtectSystem=strict forbids unless that directory is listed too.
func TestAHandInstalledAgentCanReplaceItsOwnBinary(t *testing.T) {
	for exe, dir := range map[string]string{
		"/usr/local/bin/dssone-agent":     "/usr/local/bin",
		"/opt/dssone/dssone-agent":        "/opt/dssone",
		"/opt/Dataspace One/dssone-agent": `"/opt/Dataspace One"`,
	} {
		unit, err := Definition{Executable: exe, DataDir: "/var/lib/dssone"}.SystemdUnit()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(unit, "ReadWritePaths="+dir+"\n") {
			t.Errorf("%s: the install directory is not writable, so self-update fails:\n%s", exe, unit)
		}
		if !strings.Contains(unit, "ReadWritePaths=/var/lib/dssone\n") {
			t.Errorf("%s: lost the data directory:\n%s", exe, unit)
		}
	}
}

// A deb or rpm install is updated by its package manager: /usr/bin stays
// read-only, and the unit is the packaged one exactly.
func TestAPackagedAgentLeavesItsDirectoryReadOnly(t *testing.T) {
	unit, err := Definition{Executable: "/usr/bin/dssone-agent", DataDir: "/var/lib/dssone"}.SystemdUnit()
	if err != nil {
		t.Fatal(err)
	}
	// The data directory and the shared git hooks' directory, nothing else.
	if strings.Contains(unit, "ReadWritePaths=/usr/bin") || strings.Count(unit, "ReadWritePaths=") != 2 ||
		!strings.Contains(unit, "ReadWritePaths=-"+GitHooksParent+"\n") {
		t.Errorf("a packaged agent's unit opens more than its data directory and the git hooks:\n%s", unit)
	}
}

// systemd splits ReadWritePaths= on whitespace like ExecStart, so a spaced
// data directory has to be quoted there too.
func TestReadWritePathsQuotesASpacedDirectory(t *testing.T) {
	unit, err := Definition{Executable: "/usr/bin/dssone-agent", DataDir: "/var/lib/Dataspace One"}.SystemdUnit()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, `ReadWritePaths="/var/lib/Dataspace One"`) {
		t.Errorf("unquoted:\n%s", unit)
	}
}

// A per-user unit runs in the user's own systemd instance. It must start at the
// user's sign-in (default.target; multi-user.target does not exist there), and
// must not carry the system unit's sandboxing, which needs privileges a user's
// instance usually lacks and makes the unit fail to start on many
// distributions.
func TestAUserUnitStartsAtSignInWithoutSystemSandboxing(t *testing.T) {
	d := Definition{Executable: "/home/a/.local/bin/dssone-agent", DataDir: "/home/a/.config/dssone", User: true}
	unit, err := d.SystemdUnit()
	if err != nil {
		t.Fatalf("unit: %v", err)
	}
	for _, want := range []string{"Restart=always", "WantedBy=default.target",
		"ExecStart=/home/a/.local/bin/dssone-agent run -data-dir /home/a/.config/dssone"} {
		if !strings.Contains(unit, want) {
			t.Errorf("missing %q:\n%s", want, unit)
		}
	}
	for _, refused := range []string{"multi-user.target", "ProtectSystem", "NoNewPrivileges", "ReadWritePaths", "RuntimeDirectory"} {
		if strings.Contains(unit, refused) {
			t.Errorf("a user unit carries %q:\n%s", refused, unit)
		}
	}
}

// The plist is the same either way: only where it is written and which domain
// it is bootstrapped into differ.
func TestAUserPlistIsTheSameDefinition(t *testing.T) {
	sys, err := def().LaunchdPlist()
	if err != nil {
		t.Fatal(err)
	}
	u := def()
	u.User = true
	user, err := u.LaunchdPlist()
	if err != nil {
		t.Fatal(err)
	}
	if sys != user {
		t.Errorf("the per-user plist differs from the daemon's:\n%s\n---\n%s", user, sys)
	}
}

// The service names are what every runbook, the MSI, the packages and tamper
// protection find the agent by. Pinned so that a rename is deliberate, and so
// that the legacy names stay what released agents registered.
func TestServiceNames(t *testing.T) {
	for got, want := range map[string]string{
		Name:        "DSSOneAgent",
		DisplayName: "DSS One Agent",
		UnitName:    "dssone-agent",
		Label:       "com.dataspace.dssone.agent",
		LegacyName:  "DataspaceDLPAgent",
		LegacyLabel: "com.dataspace.dlp.agent",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if Name == LegacyName || UnitName == LegacyName || Label == LegacyLabel {
		t.Error("the new names must differ from the legacy ones, or an upgrade would remove the new service")
	}
	if !strings.HasPrefix(Description, DisplayName) {
		t.Errorf("Description %q does not start with the display name", Description)
	}
}
