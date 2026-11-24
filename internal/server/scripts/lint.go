package scripts

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Rules are the library's rules, shown in the console beside the editor and
// returned with the library. The first is the one this package enforces
// before anything is stored; the tier floor is the second.
var Rules = []string{
	"DSS ONE records policy events, not people. A script is never a way to collect anything about " +
		"employees: no screenshots, keylogging, browsing history, clipboard, mail or activity. " +
		"The library refuses a script that looks like it does any of these.",
	"Every script has a risk tier. Read-only is inventory or a check; change is configuration or a " +
		"service restart; high is an install, a delete or a network change. The library will not store " +
		"a script under a tier lower than what it can see the script do. That check is a floor, not a " +
		"proof: the person who writes a script answers for its tier.",
	"Running any script needs the script.run capability, which an owner switches on in Settings, " +
		"Security controls. A change script also needs the script.run permission and a reason; a high " +
		"script also needs a second person to approve it and a fresh second factor.",
	"In a detect/fix pair, detect exits 0 when the device is compliant and 1 when it needs fixing, and " +
		"changes nothing; fix runs only where detect said 1. A dry run sends detect alone.",
	"Every script is signed with your workspace key and runs once, under the agent's service account, " +
		"with a timeout and a cap on what it prints. A per-user install runs nothing unless you allow it.",
	"Every run is in the audit log: who, why, which devices and the result. Output is kept for the " +
		"retention you choose, then cleared.",
}

// Finding is one thing the lint saw.
type Finding struct {
	// Part is "body" (the script, or detect) or "fix".
	Part string `json:"part"`
	Line int    `json:"line"`
	// What it matched, and why that matters.
	Match string `json:"match"`
	Why   string `json:"why"`
	// Tier is the floor this finding sets; empty for a refusal.
	Tier string `json:"tier,omitempty"`
}

// LintResult is what the lint saw in a script or pair.
type LintResult struct {
	// Prohibited are matches against the surveillance rule. Any one refuses
	// the script, whatever its tier.
	Prohibited []Finding `json:"prohibited"`
	// Floor is the lowest tier the script may be stored under.
	Floor string `json:"floor"`
	// Raised are the matches that set the floor above read-only.
	Raised []Finding `json:"raised"`
}

type pattern struct {
	re   *regexp.Regexp
	why  string
	tier string
}

func p(expr, why, tier string) pattern {
	return pattern{re: regexp.MustCompile(`(?i)` + expr), why: why, tier: tier}
}

// prohibited is the surveillance rule as patterns. Matched against every
// shell, because a PowerShell idiom can be called from bash and the other
// way round. It errs towards refusing: a legitimate script that trips it can
// be rewritten without the matched text; collecting about employees cannot
// be rewritten into something acceptable.
var prohibited = []pattern{
	// Screenshots and screen or camera capture.
	p(`CopyFromScreen|PrintWindow|BitBlt|\bscreencapture\b|\bgnome-screenshot\b|\bscrot\b|\bxwd\b|`+
		`import\s+-window\s+root|\bscreenshot|Windows\.Forms\.Screen|\bffmpeg\b|avfoundation|\bdshow\b|`+
		`Windows\.Media\.Capture|imagesnap`,
		"captures the screen, camera or microphone", ""),
	// Keystrokes and input.
	p(`GetAsyncKeyState|GetKeyState|SetWindowsHookEx|WH_KEYBOARD|WH_MOUSE|keylog|\blogkeys\b|/dev/input/|`+
		`\bevtest\b|\bshowkey\b|xinput\s+test|GetLastInputInfo|CGEventTap`,
		"records keystrokes or input", ""),
	// Browsing history, cookies and saved credentials.
	p(`places\.sqlite|cookies\.sqlite|formhistory\.sqlite|logins\.json|key4\.db|History\.db|`+
		`[\\/]History['"\s]|[\\/]History$|Login Data|[\\/]Cookies['"\s]|[\\/]Cookies$|Web Data|TypedURLs|`+
		`browsing.?history|Safari/History|WebCacheV01|Top Sites`,
		"reads browsing history, cookies or saved sign-ins", ""),
	// Activity: windows, clipboard, recent files, shell history, mail.
	p(`GetForegroundWindow|GetWindowText|Get-Clipboard|Windows\.Clipboard|\bpbpaste\b|\bxclip\b|\bxsel\b|`+
		`wl-paste|UserAssist|RecentDocs|TypedPaths|ActivitiesCache|Windows[\\/]Recent|ConsoleHost_history|`+
		`\.bash_history|\.zsh_history|Outlook\.Application|\.pst\b|\.ost\b|Get-WinEvent.*4624|`+
		`\blast\s+-|\bwho\s+-a|SRUDB\.dat`,
		"reads what people do: windows, clipboard, recent files, history, sign-ins or mail", ""),
}

// floors are the tier patterns: what a script can be seen to do.
var floors = []pattern{
	// High: install, delete, network change, and anything the lint cannot
	// read (downloaded or decoded code).
	p(`\bRemove-Item\b|\bRemove-Partition\b|\bClear-Disk\b|\bFormat-Volume\b|\bri\s|`+
		`(^|[\s;|&(])(del|erase|rd|rmdir|rm|shred|unlink)\s|\bdd\s+if=|\bmkfs`,
		"deletes files or disks", protocol.ScriptTierHigh),
	p(`\bmsiexec\b|\.msi\b|\bInstall-(Package|Module|Script|WindowsFeature)\b|\bUninstall-|`+
		`\b(Enable|Disable)-WindowsOptionalFeature\b|\b(winget|choco|brew|apt|apt-get|yum|dnf|zypper|snap|pip3?|npm|gem)\s+(install|uninstall|remove|purge|erase|upgrade|update)\b|`+
		`\bdpkg\s+-(i|r|P)|\brpm\s+-(i|U|e)|\binstaller\s+-pkg|\bsoftwareupdate\s+-i|Add-AppxPackage|Remove-AppxPackage`,
		"installs or removes software", protocol.ScriptTierHigh),
	p(`\bnetsh\b|NetFirewall|\b(New|Set|Remove)-NetIP|Set-DnsClient|\b(Disable|Enable|Set|Rename)-NetAdapter|`+
		`\b(iptables|ip6tables|nft|ufw|firewall-cmd|pfctl|nmcli|networksetup|scutil)\b|`+
		`\bip\s+(addr|address|link|route)\s+(add|del|delete|set|change|flush)|\broute\s+(add|delete|change)|`+
		`\bifconfig\s+\S+\s+(down|up)|[\\/]etc[\\/]hosts\b`,
		"changes the network", protocol.ScriptTierHigh),
	p(`\b(Restart|Stop)-Computer\b|(^|[\s;|&(])(shutdown|reboot|halt|poweroff)(\s|;|$)`,
		"restarts or shuts down the device", protocol.ScriptTierHigh),
	p(`\b(Enable|Disable|Suspend|Resume)-BitLocker\b|\bmanage-bde\s+-(on|off|pause|resume|unlock|lock|protectors)|\bfdesetup\s+(enable|disable)`,
		"changes disk encryption", protocol.ScriptTierHigh),
	p(`\b(New|Remove|Set|Disable|Enable)-LocalUser\b|\b(Add|Remove)-LocalGroupMember\b|\bnet\s+(user|localgroup)\b|`+
		`\b(useradd|usermod|userdel|adduser|deluser|dscl|passwd|chpasswd)\b`,
		"changes accounts or who is an administrator", protocol.ScriptTierHigh),
	p(`\bInvoke-WebRequest\b|\biwr\b|\bInvoke-RestMethod\b|\birm\b|Start-BitsTransfer|DownloadFile|DownloadString|`+
		`Net\.WebClient|\bcurl\b|\bwget\b|\bbitsadmin\b`,
		"fetches from the network, so what runs is not all in the script", protocol.ScriptTierHigh),
	p(`\bInvoke-Expression\b|\biex\b|-EncodedCommand|-enc\s|FromBase64String|\beval\b|base64\s+(-d|--decode)`,
		"runs code the library cannot read", protocol.ScriptTierHigh),

	// Change: configuration, services, files written.
	p(`\b(Restart|Stop|Start|Set|New|Suspend|Resume)-Service\b|\bsc(\.exe)?\s+(config|stop|start|delete|create)|`+
		`\bsystemctl\s+(restart|stop|start|enable|disable|reload|mask|unmask)|\bservice\s+\S+\s+(restart|stop|start|reload)|`+
		`\blaunchctl\s+(load|unload|bootout|bootstrap|kickstart|enable|disable|stop|start)`,
		"starts, stops or reconfigures a service", protocol.ScriptTierChange),
	p(`\b(Set|New|Remove|Rename|Clear)-ItemProperty\b|\b(New|Set|Clear|Copy|Move|Rename)-Item\b|`+
		`\b(Set|Add)-Content\b|\bOut-File\b|\breg(\.exe)?\s+(add|delete|import|copy|restore|load|unload)|`+
		`\bsed\s+-i|\btee\b|\b(mv|cp|touch|mkdir|ln|chmod|chown|chgrp|install)\s|\bdefaults\s+write|`+
		`\bsysctl\s+-w|\bcrontab\b`,
		"writes files, settings or the registry", protocol.ScriptTierChange),
	p(`\bSet-ExecutionPolicy\b|\b(Set|Add|Remove)-MpPreference\b|\bgpupdate\b|\bSet-(Date|TimeZone)\b|`+
		`\bschtasks(\.exe)?\s+/(create|delete|change|run|end)|\b(Register|Unregister|Set|Enable|Disable|Start|Stop)-ScheduledTask\b|`+
		`\b(Stop-Process|kill|pkill|killall|taskkill)\b|\bw32tm\s+/resync|\bpowercfg\s+/(change|set)`,
		"changes system configuration or stops processes", protocol.ScriptTierChange),
}

// redirect finds output redirected to a file: "> file", ">> file", "2> file".
// Redirections to the null device or another stream are not writes.
var redirect = regexp.MustCompile(`\d?>>?\s*([^\s;|&)]+)`)

func writesFile(line string) (string, bool) {
	for _, m := range redirect.FindAllStringSubmatch(line, -1) {
		target := strings.Trim(strings.ToLower(m[1]), `"'`)
		switch {
		case target == "$null", target == "/dev/null", target == "nul", target == "null",
			strings.HasPrefix(target, "&"), strings.HasPrefix(target, "="), isNumber(target):
			// A number is a comparison ("> 90" in awk or (( ))), not a file.
			continue
		}
		return m[0], true
	}
	return "", false
}

func isNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

// stripComment drops a trailing comment: what follows '#' at the start of a
// line or after whitespace. Good enough for a floor: a '#' inside a string
// only makes the lint see less of that line, never more.
func stripComment(line string) string {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") {
		return ""
	}
	if i := strings.Index(line, " #"); i >= 0 {
		return line[:i]
	}
	return line
}

func lintPart(part, body string, res *LintResult) {
	// The surveillance rule reads comments too: a comment is where intent is
	// most often written down.
	for i, line := range strings.Split(body, "\n") {
		for _, pat := range prohibited {
			if m := pat.re.FindString(line); m != "" {
				res.Prohibited = append(res.Prohibited, Finding{Part: part, Line: i + 1, Match: strings.TrimSpace(m), Why: pat.why})
			}
		}
		code := stripComment(line)
		if strings.TrimSpace(code) == "" {
			continue
		}
		for _, pat := range floors {
			if m := pat.re.FindString(code); m != "" {
				res.Raised = append(res.Raised, Finding{Part: part, Line: i + 1, Match: strings.TrimSpace(m), Why: pat.why, Tier: pat.tier})
			}
		}
		if m, ok := writesFile(code); ok {
			res.Raised = append(res.Raised, Finding{Part: part, Line: i + 1, Match: strings.TrimSpace(m),
				Why: "redirects output into a file", Tier: protocol.ScriptTierChange})
		}
	}
}

// Lint reads a script, or a detect/fix pair. The floor is the highest tier
// any finding sets.
func Lint(body, fix string) LintResult {
	res := LintResult{Prohibited: []Finding{}, Raised: []Finding{}, Floor: protocol.ScriptTierReadOnly}
	lintPart("body", body, &res)
	if fix != "" {
		lintPart("fix", fix, &res)
	}
	for _, f := range res.Raised {
		if protocol.ScriptTierRank(f.Tier) > protocol.ScriptTierRank(res.Floor) {
			res.Floor = f.Tier
		}
	}
	return res
}

// DetectRaises is what in a detect body sets the floor above read-only. A
// detect must change nothing -- it is what a dry run sends -- so any finding
// here refuses the pair.
func (r LintResult) DetectRaises() []Finding {
	var out []Finding
	for _, f := range r.Raised {
		if f.Part == "body" {
			out = append(out, f)
		}
	}
	return out
}

// Digest identifies a version's content: what a high-tier approval names, so
// the version approved is the version run.
func Digest(shell, tier, body, fix string, timeoutSeconds int) string {
	h := sha256.New()
	for _, s := range []string{shell, tier, body, fix, strconv.Itoa(timeoutSeconds)} {
		fmt.Fprintf(h, "%d:%s\x00", len(s), s)
	}
	return hex.EncodeToString(h.Sum(nil))
}
