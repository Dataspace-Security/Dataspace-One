package appcontrol

import (
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Local administrator monitoring: who can administer this machine. The
// agent reads the groups each report; the server keeps the current set per
// device and records each addition and removal as it sees them change.

// unixAdminGroups are the groups that grant administration on Linux
// (sudo on Debian and Ubuntu, wheel on Red Hat, SUSE and Arch, admin on
// older Ubuntu) and macOS (admin).
var unixAdminGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true}

// ParseGroupFile reads /etc/group and /etc/passwd content: members of the
// administrator groups, listed or by primary group. root is left out: it is
// the administrator by definition, on every machine.
func ParseGroupFile(group, passwd string) []protocol.LocalAdmin {
	seen := map[string]bool{}
	var out []protocol.LocalAdmin
	add := func(acct, grp string) {
		acct = strings.TrimSpace(acct)
		if acct == "" || acct == "root" || seen[acct+"\x00"+grp] {
			return
		}
		seen[acct+"\x00"+grp] = true
		out = append(out, protocol.LocalAdmin{Account: acct, Group: grp})
	}
	gids := map[string]string{}
	for _, line := range strings.Split(group, "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 || !unixAdminGroups[f[0]] {
			continue
		}
		gids[f[2]] = f[0]
		for _, m := range strings.Split(f[3], ",") {
			add(m, f[0])
		}
	}
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 {
			continue
		}
		if g, ok := gids[f[3]]; ok {
			add(f[0], g)
		}
	}
	return sortAdmins(out)
}

// ParseDsclMembers reads `dscl . -read /Groups/admin GroupMembership`.
func ParseDsclMembers(out string) []protocol.LocalAdmin {
	var admins []protocol.LocalAdmin
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "GroupMembership:")
		if !ok {
			continue
		}
		for _, m := range strings.Fields(rest) {
			if m != "root" {
				admins = append(admins, protocol.LocalAdmin{Account: m, Group: "admin"})
			}
		}
	}
	return sortAdmins(admins)
}

// ParseWindowsAdmins reads the PowerShell probe's lines, one
// "DOMAIN\name" per member of the built-in Administrators group (SID
// S-1-5-32-544, whatever the group is called in this language).
func ParseWindowsAdmins(out string) []protocol.LocalAdmin {
	var admins []protocol.LocalAdmin
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == `\` {
			continue
		}
		admins = append(admins, protocol.LocalAdmin{Account: line, Group: "Administrators"})
	}
	return sortAdmins(admins)
}

func sortAdmins(a []protocol.LocalAdmin) []protocol.LocalAdmin {
	sort.Slice(a, func(i, j int) bool {
		if a[i].Account != a[j].Account {
			return a[i].Account < a[j].Account
		}
		return a[i].Group < a[j].Group
	})
	if len(a) > protocol.HostReportMaxAdmins {
		a = a[:protocol.HostReportMaxAdmins]
	}
	return a
}
