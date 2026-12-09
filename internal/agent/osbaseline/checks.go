package osbaseline

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// rules implements the catalogue (internal/baseline) for each OS. Every
// program runs without a shell; every PowerShell script is a constant and
// takes its few inputs (a registry path from this file, a number) through
// the environment.
var rules = map[string]rule{
	"win.firewall.enabled":    {check: winFirewallCheck, remediate: winFirewallRemediate, rollback: winFirewallRollback},
	"win.smbv1.disabled":      {check: winSMB1Check, remediate: winSMB1Remediate, rollback: winSMB1Rollback},
	"win.screenlock.timeout":  {check: winScreenLockCheck, remediate: winScreenLockRemediate, rollback: winRegRollback(winSystemPolicy, "InactivityTimeoutSecs")},
	"win.password.min_length": {check: winPasswordCheck, remediate: winPasswordRemediate, rollback: winPasswordRollback},
	"win.bitlocker.os_volume": {check: winBitLockerCheck},
	"win.autoupdate.enabled":  {check: winAutoUpdateCheck, remediate: winAutoUpdateRemediate, rollback: winRegRollback(winAUPolicy, "NoAutoUpdate")},

	"linux.ssh.root_login_disabled": {check: sshRootCheck, remediate: sshRootRemediate, rollback: sshRootRollback},
	"linux.firewall.enabled":        {check: linuxFirewallCheck},
	"linux.password.min_length":     {check: pwqualityCheck, remediate: pwqualityRemediate, rollback: dropInRollback(pwqualityDropIn)},
	"linux.disk.encryption":         {check: linuxEncryptionCheck},
	"linux.autoupdate.enabled":      {check: linuxAutoUpdateCheck, remediate: linuxAutoUpdateRemediate, rollback: linuxAutoUpdateRollback},

	"mac.firewall.enabled":        {check: macFirewallCheck, remediate: macFirewallRemediate, rollback: macFirewallRollback},
	"mac.gatekeeper.enabled":      {check: macGatekeeperCheck, remediate: macGatekeeperRemediate, rollback: macGatekeeperRollback},
	"mac.filevault.enabled":       {check: macFileVaultCheck},
	"mac.autoupdate.enabled":      {check: macAutoUpdateCheck, remediate: macAutoUpdateRemediate, rollback: macAutoUpdateRollback},
	"mac.ssh.root_login_disabled": {check: sshRootCheck},
}

func run(ctx context.Context, h Host, name string, args ...string) (string, error) {
	out, _, err := h.Run(ctx, name, args...)
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// --- Windows -----------------------------------------------------------------

const (
	winSystemPolicy = `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	winAUPolicy     = `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
)

const psRegGet = `$v = (Get-ItemProperty -LiteralPath $env:DSS_KEY -Name $env:DSS_NAME -ErrorAction SilentlyContinue).($env:DSS_NAME)
if ($null -ne $v) { [string]$v }`

const psRegSet = `if (-not (Test-Path -LiteralPath $env:DSS_KEY)) { New-Item -Path $env:DSS_KEY -Force | Out-Null }
Set-ItemProperty -LiteralPath $env:DSS_KEY -Name $env:DSS_NAME -Value ([int]$env:DSS_VALUE) -Type DWord`

const psRegDel = `Remove-ItemProperty -LiteralPath $env:DSS_KEY -Name $env:DSS_NAME -ErrorAction SilentlyContinue`

func ps(ctx context.Context, h Host, script string, env ...string) (string, error) {
	out, err := h.PowerShell(ctx, script, env...)
	return strings.TrimSpace(string(out)), err
}

// regDWORD reads a DWORD policy value; ok false when it is not set.
func regDWORD(ctx context.Context, h Host, key, name string) (int, bool, error) {
	out, err := ps(ctx, h, psRegGet, "DSS_KEY="+key, "DSS_NAME="+name)
	if err != nil {
		return 0, false, err
	}
	if out == "" {
		return 0, false, nil
	}
	v, err := strconv.Atoi(out)
	if err != nil {
		return 0, false, fmt.Errorf("%s\\%s is %q, not a number", key, name, out)
	}
	return v, true, nil
}

func setRegDWORD(ctx context.Context, h Host, key, name string, v int) error {
	_, err := ps(ctx, h, psRegSet, "DSS_KEY="+key, "DSS_NAME="+name, "DSS_VALUE="+strconv.Itoa(v))
	return err
}

// regPrevious records a DWORD as a rollback value: the number, or "unset".
func regPrevious(v int, ok bool) string {
	if !ok {
		return "unset"
	}
	return strconv.Itoa(v)
}

func winRegRollback(key, name string) func(context.Context, Host, string) error {
	return func(ctx context.Context, h Host, prev string) error {
		if prev == "unset" {
			_, err := ps(ctx, h, psRegDel, "DSS_KEY="+key, "DSS_NAME="+name)
			return err
		}
		v, err := strconv.Atoi(prev)
		if err != nil {
			return fmt.Errorf("recorded value %q is not a number", prev)
		}
		return setRegDWORD(ctx, h, key, name, v)
	}
}

const psFirewallGet = `Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }`

// parseFirewallProfiles reads "Domain=True" lines.
func parseFirewallProfiles(out string) map[string]bool {
	m := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k != "" {
			m[k] = strings.EqualFold(strings.TrimSpace(v), "true")
		}
	}
	return m
}

func profilesString(m map[string]bool) string {
	var parts []string
	for k, v := range m {
		parts = append(parts, fmt.Sprintf("%s=%t", k, v))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func winFirewallCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	out, err := ps(ctx, h, psFirewallGet)
	if err != nil {
		return false, "", err
	}
	m := parseFirewallProfiles(out)
	if len(m) == 0 {
		return false, "", errors.New("no firewall profiles reported")
	}
	pass := true
	for _, on := range m {
		pass = pass && on
	}
	return pass, profilesString(m), nil
}

func winFirewallRemediate(ctx context.Context, h Host, _ int) (string, error) {
	out, err := ps(ctx, h, psFirewallGet)
	if err != nil {
		return "", err
	}
	prev := profilesString(parseFirewallProfiles(out))
	_, err = ps(ctx, h, `Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True`)
	return prev, err
}

var profileListRe = regexp.MustCompile(`^(Domain|Private|Public)=(true|false)(,(Domain|Private|Public)=(true|false)){0,2}$`)

func winFirewallRollback(ctx context.Context, h Host, prev string) error {
	if !profileListRe.MatchString(prev) {
		return fmt.Errorf("recorded firewall state %q is not usable", prev)
	}
	_, err := ps(ctx, h, `foreach ($p in $env:DSS_PREV.Split(',')) { $n, $v = $p.Split('='); Set-NetFirewallProfile -Profile $n -Enabled ([bool]::Parse($v)) }`,
		"DSS_PREV="+prev)
	return err
}

func winSMB1Check(ctx context.Context, h Host, _ int) (bool, string, error) {
	out, err := ps(ctx, h, `[string](Get-SmbServerConfiguration).EnableSMB1Protocol`)
	if err != nil {
		return false, "", err
	}
	on := strings.EqualFold(out, "true")
	return !on, "SMB1 server " + map[bool]string{true: "enabled", false: "disabled"}[on], nil
}

func winSMB1Remediate(ctx context.Context, h Host, _ int) (string, error) {
	out, err := ps(ctx, h, `[string](Get-SmbServerConfiguration).EnableSMB1Protocol`)
	if err != nil {
		return "", err
	}
	_, err = ps(ctx, h, `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false`)
	return strings.ToLower(out), err
}

func winSMB1Rollback(ctx context.Context, h Host, prev string) error {
	if prev != "true" {
		return nil // it was already off: nothing to put back
	}
	_, err := ps(ctx, h, `Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -Confirm:$false`)
	return err
}

func winScreenLockCheck(ctx context.Context, h Host, value int) (bool, string, error) {
	v, ok, err := regDWORD(ctx, h, winSystemPolicy, "InactivityTimeoutSecs")
	if err != nil {
		return false, "", err
	}
	if !ok || v == 0 {
		return false, "no inactivity lock set", nil
	}
	return v <= value, fmt.Sprintf("locks after %d s", v), nil
}

func winScreenLockRemediate(ctx context.Context, h Host, value int) (string, error) {
	v, ok, err := regDWORD(ctx, h, winSystemPolicy, "InactivityTimeoutSecs")
	if err != nil {
		return "", err
	}
	return regPrevious(v, ok), setRegDWORD(ctx, h, winSystemPolicy, "InactivityTimeoutSecs", value)
}

var minPwLenRe = regexp.MustCompile(`(?im)^\s*Minimum password length[^0-9\r\n]*(\d+)`)

// winMinPasswordLength reads `net accounts`.
func winMinPasswordLength(ctx context.Context, h Host) (int, error) {
	out, err := run(ctx, h, "net", "accounts")
	if err != nil {
		return 0, err
	}
	m := minPwLenRe.FindStringSubmatch(out)
	if m == nil {
		return 0, errors.New("net accounts did not show the minimum password length")
	}
	return strconv.Atoi(m[1])
}

func winPasswordCheck(ctx context.Context, h Host, value int) (bool, string, error) {
	n, err := winMinPasswordLength(ctx, h)
	if err != nil {
		return false, "", err
	}
	return n >= value, fmt.Sprintf("minimum length %d", n), nil
}

func winPasswordRemediate(ctx context.Context, h Host, value int) (string, error) {
	n, err := winMinPasswordLength(ctx, h)
	if err != nil {
		return "", err
	}
	_, err = run(ctx, h, "net", "accounts", "/minpwlen:"+strconv.Itoa(value))
	return strconv.Itoa(n), err
}

func winPasswordRollback(ctx context.Context, h Host, prev string) error {
	n, err := strconv.Atoi(prev)
	if err != nil || n < 0 || n > 128 {
		return fmt.Errorf("recorded length %q is not usable", prev)
	}
	_, err = run(ctx, h, "net", "accounts", "/minpwlen:"+strconv.Itoa(n))
	return err
}

func winBitLockerCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	out, err := ps(ctx, h, `[string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus`)
	if err != nil {
		return false, "", err
	}
	return strings.EqualFold(out, "On"), "system drive protection " + out, nil
}

func winAutoUpdateCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	v, ok, err := regDWORD(ctx, h, winAUPolicy, "NoAutoUpdate")
	if err != nil {
		return false, "", err
	}
	if ok && v == 1 {
		return false, "Automatic Updates turned off by policy (NoAutoUpdate=1)", nil
	}
	return true, "Automatic Updates not turned off by policy", nil
}

func winAutoUpdateRemediate(ctx context.Context, h Host, _ int) (string, error) {
	v, ok, err := regDWORD(ctx, h, winAUPolicy, "NoAutoUpdate")
	if err != nil {
		return "", err
	}
	return regPrevious(v, ok), setRegDWORD(ctx, h, winAUPolicy, "NoAutoUpdate", 0)
}

// --- SSH (Linux and macOS) ------------------------------------------------------

const sshDropIn = "/etc/ssh/sshd_config.d/00-dssone-baseline.conf"

// sshPermitRootLogin reads the effective setting from `sshd -T`.
func sshPermitRootLogin(ctx context.Context, h Host) (string, error) {
	if h.LookPath("sshd") != nil {
		return "", errNotApplicable
	}
	out, err := run(ctx, h, "sshd", "-T")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(f[0], "permitrootlogin") {
			return strings.ToLower(f[1]), nil
		}
	}
	return "", errors.New("sshd -T did not show permitrootlogin")
}

func sshRootCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	v, err := sshPermitRootLogin(ctx, h)
	if err != nil {
		return false, "", err
	}
	return v == "no", "PermitRootLogin " + v, nil
}

func reloadSSHD(ctx context.Context, h Host) error {
	if _, err := run(ctx, h, "systemctl", "reload", "ssh"); err == nil {
		return nil
	}
	_, err := run(ctx, h, "systemctl", "reload", "sshd")
	return err
}

func sshRootRemediate(ctx context.Context, h Host, _ int) (string, error) {
	prev, err := sshPermitRootLogin(ctx, h)
	if err != nil {
		return "", err
	}
	// sshd takes the first value it reads: a drop-in only wins when the
	// main file includes the drop-in directory before its own setting.
	main, err := h.ReadFile("/etc/ssh/sshd_config")
	if err != nil || !regexp.MustCompile(`(?m)^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf`).Match(main) {
		return "", errors.New("sshd_config does not include /etc/ssh/sshd_config.d; the agent does not edit sshd_config itself")
	}
	if err := h.WriteFile(sshDropIn, []byte("# Written by DSS One (baseline rule linux.ssh.root_login_disabled, approved remediation).\nPermitRootLogin no\n")); err != nil {
		return "", err
	}
	if _, err := run(ctx, h, "sshd", "-t"); err != nil {
		_ = h.Remove(sshDropIn)
		return "", fmt.Errorf("sshd refused the configuration, change removed: %w", err)
	}
	return prev, reloadSSHD(ctx, h)
}

func sshRootRollback(ctx context.Context, h Host, _ string) error {
	if err := h.Remove(sshDropIn); err != nil {
		return err
	}
	if _, err := run(ctx, h, "sshd", "-t"); err != nil {
		return err
	}
	return reloadSSHD(ctx, h)
}

// --- Linux ------------------------------------------------------------------------

func linuxFirewallCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	tools := 0
	if h.LookPath("ufw") == nil {
		tools++
		if out, _, _ := h.Run(ctx, "ufw", "status"); strings.Contains(string(out), "Status: active") {
			return true, "ufw active", nil
		}
	}
	if h.LookPath("firewall-cmd") == nil {
		tools++
		if out, _, _ := h.Run(ctx, "firewall-cmd", "--state"); strings.TrimSpace(string(out)) == "running" {
			return true, "firewalld running", nil
		}
	}
	if h.LookPath("nft") == nil {
		tools++
		if out, _, _ := h.Run(ctx, "nft", "list", "ruleset"); strings.Contains(string(out), "hook input") {
			return true, "nftables input rules present", nil
		}
	}
	if tools == 0 {
		return false, "no firewall tool (ufw, firewalld, nftables) found", nil
	}
	return false, "no active host firewall", nil
}

const pwqualityDropIn = "/etc/security/pwquality.conf.d/99-dssone-baseline.conf"

var minlenRe = regexp.MustCompile(`(?m)^\s*minlen\s*=\s*(\d+)`)

// pwqualityMinlen is the effective minlen: pwquality.conf, then the drop-in
// files in name order, the last setting winning.
func pwqualityMinlen(h Host) (int, bool, error) {
	main, err := h.ReadFile("/etc/security/pwquality.conf")
	if err != nil {
		return 0, false, errNotApplicable
	}
	files := [][]byte{main}
	drop, _ := h.Glob("/etc/security/pwquality.conf.d/*.conf")
	sort.Strings(drop)
	for _, p := range drop {
		if b, err := h.ReadFile(p); err == nil {
			files = append(files, b)
		}
	}
	n, set := 0, false
	for _, b := range files {
		for _, m := range minlenRe.FindAllSubmatch(b, -1) {
			n, _ = strconv.Atoi(string(m[1]))
			set = true
		}
	}
	return n, set, nil
}

func pwqualityCheck(_ context.Context, h Host, value int) (bool, string, error) {
	n, set, err := pwqualityMinlen(h)
	if err != nil {
		return false, "", err
	}
	if !set {
		return false, "minlen not set (pam_pwquality default 8)", nil
	}
	return n >= value, fmt.Sprintf("minlen %d", n), nil
}

func pwqualityRemediate(_ context.Context, h Host, value int) (string, error) {
	n, set, err := pwqualityMinlen(h)
	if err != nil {
		return "", err
	}
	if err := h.WriteFile(pwqualityDropIn, []byte(fmt.Sprintf("# Written by DSS One (baseline rule linux.password.min_length, approved remediation).\nminlen = %d\n", value))); err != nil {
		return "", err
	}
	return regPrevious(n, set), nil
}

func dropInRollback(path string) func(context.Context, Host, string) error {
	return func(_ context.Context, h Host, _ string) error { return h.Remove(path) }
}

func linuxEncryptionCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	src, err := run(ctx, h, "findmnt", "-no", "SOURCE", "/")
	if err != nil {
		return false, "", err
	}
	src = strings.TrimSpace(src)
	if src == "" || strings.HasPrefix(src, "-") {
		return false, "", errors.New("findmnt did not name the root device")
	}
	types, err := run(ctx, h, "lsblk", "-s", "-n", "-o", "TYPE", src)
	if err != nil {
		return false, "", err
	}
	for _, t := range strings.Fields(types) {
		if t == "crypt" {
			return true, "root on dm-crypt (" + src + ")", nil
		}
	}
	return false, "root on " + src + ", not encrypted", nil
}

const aptAutoDropIn = "/etc/apt/apt.conf.d/52dssone-auto-upgrades"

var aptUnattendedRe = regexp.MustCompile(`(?m)^APT::Periodic::Unattended-Upgrade\s+"1";`)

func linuxAutoUpdateCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	if h.LookPath("apt-config") == nil {
		out, err := run(ctx, h, "apt-config", "dump")
		if err != nil {
			return false, "", err
		}
		st, _, _ := h.Run(ctx, "dpkg-query", "-W", "-f=${db:Status-Abbrev}", "unattended-upgrades")
		installed := strings.HasPrefix(string(st), "ii")
		on := aptUnattendedRe.MatchString(out)
		switch {
		case on && installed:
			return true, "unattended-upgrades on", nil
		case !installed:
			return false, "unattended-upgrades is not installed", nil
		}
		return false, "unattended-upgrades installed but not switched on", nil
	}
	if h.LookPath("systemctl") == nil {
		for _, unit := range []string{"dnf-automatic-install.timer", "dnf-automatic.timer"} {
			if out, _, _ := h.Run(ctx, "systemctl", "is-enabled", unit); strings.TrimSpace(string(out)) == "enabled" {
				return true, unit + " enabled", nil
			}
		}
		if h.LookPath("dnf") == nil {
			return false, "dnf-automatic timer not enabled", nil
		}
	}
	return false, "", errNotApplicable
}

func linuxAutoUpdateRemediate(ctx context.Context, h Host, _ int) (string, error) {
	if h.LookPath("apt-config") == nil {
		st, _, _ := h.Run(ctx, "dpkg-query", "-W", "-f=${db:Status-Abbrev}", "unattended-upgrades")
		if !strings.HasPrefix(string(st), "ii") {
			return "", errors.New("unattended-upgrades is not installed; the agent does not install packages for a baseline")
		}
		return "apt", h.WriteFile(aptAutoDropIn, []byte("// Written by DSS One (baseline rule linux.autoupdate.enabled, approved remediation).\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"))
	}
	if out, _, _ := h.Run(ctx, "systemctl", "cat", "dnf-automatic-install.timer"); len(out) == 0 {
		return "", errors.New("dnf-automatic is not installed; the agent does not install packages for a baseline")
	}
	_, err := run(ctx, h, "systemctl", "enable", "--now", "dnf-automatic-install.timer")
	return "dnf", err
}

func linuxAutoUpdateRollback(ctx context.Context, h Host, prev string) error {
	switch prev {
	case "apt":
		return h.Remove(aptAutoDropIn)
	case "dnf":
		_, err := run(ctx, h, "systemctl", "disable", "--now", "dnf-automatic-install.timer")
		return err
	}
	return fmt.Errorf("recorded value %q is not usable", prev)
}

// --- macOS --------------------------------------------------------------------------

const socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func macFirewallOn(ctx context.Context, h Host) (bool, error) {
	out, err := run(ctx, h, socketfilterfw, "--getglobalstate")
	if err != nil {
		return false, err
	}
	l := strings.ToLower(out)
	return strings.Contains(l, "enabled") || strings.Contains(l, "state = 1"), nil
}

func macFirewallCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	on, err := macFirewallOn(ctx, h)
	return on, "application firewall " + map[bool]string{true: "on", false: "off"}[on], err
}

func macFirewallRemediate(ctx context.Context, h Host, _ int) (string, error) {
	on, err := macFirewallOn(ctx, h)
	if err != nil {
		return "", err
	}
	_, err = run(ctx, h, socketfilterfw, "--setglobalstate", "on")
	return strconv.FormatBool(on), err
}

func macFirewallRollback(ctx context.Context, h Host, prev string) error {
	if prev != "false" {
		return nil
	}
	_, err := run(ctx, h, socketfilterfw, "--setglobalstate", "off")
	return err
}

func macGatekeeperOn(ctx context.Context, h Host) (bool, error) {
	out, _, err := h.Run(ctx, "/usr/sbin/spctl", "--status")
	s := strings.ToLower(string(out))
	if strings.Contains(s, "assessments enabled") {
		return true, nil
	}
	if strings.Contains(s, "assessments disabled") {
		return false, nil
	}
	return false, fmt.Errorf("spctl --status: %v %s", err, strings.TrimSpace(string(out)))
}

func macGatekeeperCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	on, err := macGatekeeperOn(ctx, h)
	return on, "Gatekeeper " + map[bool]string{true: "on", false: "off"}[on], err
}

func macGatekeeperRemediate(ctx context.Context, h Host, _ int) (string, error) {
	on, err := macGatekeeperOn(ctx, h)
	if err != nil {
		return "", err
	}
	_, err = run(ctx, h, "/usr/sbin/spctl", "--master-enable")
	return strconv.FormatBool(on), err
}

func macGatekeeperRollback(ctx context.Context, h Host, prev string) error {
	if prev != "false" {
		return nil
	}
	_, err := run(ctx, h, "/usr/sbin/spctl", "--master-disable")
	return err
}

func macFileVaultCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	out, err := run(ctx, h, "/usr/bin/fdesetup", "status")
	if err != nil {
		return false, "", err
	}
	line := strings.TrimSpace(strings.Split(out, "\n")[0])
	return strings.Contains(line, "FileVault is On"), line, nil
}

const macSUPlist = "/Library/Preferences/com.apple.SoftwareUpdate"

func macAutoCheck(ctx context.Context, h Host) (string, error) {
	out, _, err := h.Run(ctx, "/usr/bin/defaults", "read", macSUPlist, "AutomaticCheckEnabled")
	v := strings.TrimSpace(string(out))
	if err != nil && strings.Contains(v, "does not exist") {
		return "unset", nil
	}
	if err != nil {
		return "", fmt.Errorf("defaults read: %w", err)
	}
	return v, nil
}

func macAutoUpdateCheck(ctx context.Context, h Host, _ int) (bool, string, error) {
	v, err := macAutoCheck(ctx, h)
	if err != nil {
		return false, "", err
	}
	// Unset means the macOS default, which is on.
	return v == "1" || v == "unset", "AutomaticCheckEnabled " + v, nil
}

func macAutoUpdateRemediate(ctx context.Context, h Host, _ int) (string, error) {
	v, err := macAutoCheck(ctx, h)
	if err != nil {
		return "", err
	}
	_, err = run(ctx, h, "/usr/bin/defaults", "write", macSUPlist, "AutomaticCheckEnabled", "-bool", "true")
	return v, err
}

func macAutoUpdateRollback(ctx context.Context, h Host, prev string) error {
	var err error
	switch prev {
	case "unset":
		_, err = run(ctx, h, "/usr/bin/defaults", "delete", macSUPlist, "AutomaticCheckEnabled")
	case "0":
		_, err = run(ctx, h, "/usr/bin/defaults", "write", macSUPlist, "AutomaticCheckEnabled", "-bool", "false")
	case "1":
	default:
		err = fmt.Errorf("recorded value %q is not usable", prev)
	}
	return err
}
