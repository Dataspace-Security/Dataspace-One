package verdict

// Request enrichment: turning what a kernel shim can cheaply report into what
// policy is written against. Portable (no build tag) so every rule here is
// tested on every OS; the per-OS lookups that feed it are in enrich_*.go.
//
// This is the "user mode is smart" half of the split taken one step further.
// The Windows driver reports NT paths (\Device\HarddiskVolume5\x.docx) and a
// SID because those are what it has at IRQL PASSIVE without calling anything
// that can block on the network; turning them into E:\x.docx and CORP\asha is
// a drive-letter table and a directory lookup, which belong out here, inside
// the decision budget, where a slow domain controller costs a timeout-allow.

import (
	"strconv"
	"strings"
)

const (
	ntDevicePrefix = `\Device\`
	ntMupPrefix    = `\Device\Mup\`
	globalRoot     = `\\?\GLOBALROOT`
)

// ntToDOSPath rewrites an NT path into the Win32 form a user, a policy and
// os.Open all understand.
//
// devices maps a DOS device name ("E:") to its NT target
// ("\Device\HarddiskVolume5"), as QueryDosDevice reports it. The longest
// matching target wins, and a match must end at a path separator, so
// \Device\HarddiskVolume1 never claims \Device\HarddiskVolume10\x.
//
// A path under \Device\Mup is a UNC path. A device with no drive letter falls
// back to the \\?\GLOBALROOT form, which CreateFile still opens. Anything
// that is not an NT device path is returned unchanged.
func ntToDOSPath(p string, devices map[string]string) string {
	if !hasPrefixFold(p, ntDevicePrefix) {
		return p
	}
	if hasPrefixFold(p, ntMupPrefix) {
		rest := p[len(ntMupPrefix):]
		// Some redirectors insert a ;-prefixed component ahead of the server
		// (\Device\Mup\;LanmanRedirector\;Z:0000...\server\share). Drop the
		// ones that start with ';'.
		for strings.HasPrefix(rest, ";") {
			i := strings.IndexByte(rest, '\\')
			if i < 0 {
				return p
			}
			rest = rest[i+1:]
		}
		return `\\` + rest
	}

	bestDrive, bestLen := "", 0
	for drive, target := range devices {
		t := strings.TrimRight(target, `\`)
		if len(t) <= bestLen || !hasPrefixFold(p, t) {
			continue
		}
		if len(p) > len(t) && p[len(t)] != '\\' {
			continue
		}
		bestDrive, bestLen = drive, len(t)
	}
	if bestLen > 0 {
		return bestDrive + p[bestLen:]
	}
	return globalRoot + p
}

// shareRoot returns \\server\share for a UNC path, or "" when p is not one.
func shareRoot(p string) string {
	if !strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) {
		return ""
	}
	parts := strings.SplitN(p[2:], `\`, 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return `\\` + parts[0] + `\` + parts[1]
}

// enrichWindows applies the Windows rewrites. account resolves a SID string
// to DOMAIN\user and returns "" when it cannot.
func enrichWindows(r Request, devices map[string]string, account func(sid string) string) Request {
	r.Path = ntToDOSPath(r.Path, devices)
	r.Process = ntToDOSPath(r.Process, devices)
	if r.DestKind == "share" {
		// The driver's volume for every share is \Device\Mup. The share a
		// policy names is the \\server\share the file is on.
		if root := shareRoot(r.Path); root != "" {
			r.DestVolume = root
		}
	} else {
		r.DestVolume = ntToDOSPath(r.DestVolume, devices)
	}
	if r.User == "" && r.SID != "" && account != nil {
		r.User = account(r.SID)
	}
	return r
}

// enrichUID fills User from a numeric uid in SID, the convention the macOS
// extension and the Linux enforcer share. name returns "" when the uid has
// no account.
func enrichUID(r Request, name func(uid string) string) Request {
	if r.User != "" || r.SID == "" || name == nil {
		return r
	}
	if _, err := strconv.ParseUint(r.SID, 10, 32); err != nil {
		return r
	}
	r.User = name(r.SID)
	return r
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
