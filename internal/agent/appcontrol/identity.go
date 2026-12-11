package appcontrol

import (
	"regexp"
	"strings"
	"sync"
	"time"
)

// Identity is who stands behind an executable, as far as this device can
// tell: the code signer (Windows, macOS) or the owning package (Linux).
// Empty fields are unknown, never "unsigned by anyone".
type Identity struct {
	Signed bool `json:"signed,omitempty"`
	// Publisher is the Windows signer subject's organisation or common name,
	// the macOS Developer ID authority's name, or the Linux package's
	// vendor (RPM) or maintainer (Debian).
	Publisher string `json:"publisher,omitempty"`
	// Subject is the full Windows signer subject ("CN=..., O=..., C=US").
	Subject string `json:"subject,omitempty"`
	// Thumbprint is the Windows signing certificate's SHA-1 thumbprint.
	Thumbprint string `json:"thumbprint,omitempty"`
	// TeamID is the macOS team identifier.
	TeamID string `json:"team_id,omitempty"`
	// Package is the Linux package that owns the file.
	Package string `json:"package,omitempty"`
}

// identityTimeout bounds one lookup: on Linux it runs inside the exec gate,
// where every program start on the machine waits for the answer.
const identityTimeout = 2 * time.Second

// IdentityCache remembers identities by file identity (FileKey): a
// signature check or a package query is a process start of its own. A file
// rewritten in place has a new change time, so it is looked up again even
// if its size and mtime were put back.
type IdentityCache struct {
	mu     sync.Mutex
	m      map[FileKey]Identity
	lookup func(string) Identity
	key    func(string) (FileKey, bool)
}

// NewIdentityCache uses this platform's lookup.
func NewIdentityCache() *IdentityCache { return &IdentityCache{lookup: lookupIdentity} }

// Identify answers from the cache or looks the file up. The answer is
// cached only when the file at exe is the same one after the lookup as
// before it, so a swap during a slow lookup is not remembered.
func (c *IdentityCache) Identify(exe string) Identity {
	keyOf := c.key
	if keyOf == nil {
		keyOf = pathKey
	}
	key, ok := keyOf(exe)
	if !ok {
		return Identity{}
	}
	c.mu.Lock()
	id, hit := c.m[key]
	c.mu.Unlock()
	if hit {
		return id
	}
	id = c.lookup(exe)
	if after, ok := keyOf(exe); ok && after == key {
		c.mu.Lock()
		if c.m == nil || len(c.m) >= maxCache {
			c.m = map[FileKey]Identity{}
		}
		c.m[key] = id
		c.mu.Unlock()
	}
	return id
}

// --- parsers, platform-neutral so they are tested everywhere ---------------

var authorityTeam = regexp.MustCompile(`^(.*) \(([A-Z0-9]{10})\)$`)

// ParseCodesign reads `codesign -dvv <path>` output (it writes to stderr):
// the first Authority line is the leaf, "Developer ID Application: Name
// (TEAMID)" for a Developer ID app, "Software Signing" for Apple's own.
func ParseCodesign(out string) Identity {
	var id Identity
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Authority=") && id.Publisher == "":
			a := strings.TrimPrefix(line, "Authority=")
			id.Signed = true
			if _, name, ok := strings.Cut(a, ": "); ok {
				a = name
			}
			if m := authorityTeam.FindStringSubmatch(a); m != nil {
				a = m[1]
				if id.TeamID == "" {
					id.TeamID = m[2]
				}
			}
			id.Publisher = a
		case strings.HasPrefix(line, "TeamIdentifier="):
			t := strings.TrimPrefix(line, "TeamIdentifier=")
			if t != "not set" && t != "" {
				id.TeamID = t
			}
		case strings.HasPrefix(line, "Signature=adhoc"):
			// An ad-hoc signature names nobody.
			id.Signed = false
		}
	}
	if id.Publisher == "Software Signing" {
		id.Publisher = "Apple"
	}
	return id
}

// ParseAuthenticode reads the agent's PowerShell probe output, three lines:
// the signature status, the signer subject and the thumbprint.
func ParseAuthenticode(out string) Identity {
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	for len(lines) < 3 {
		lines = append(lines, "")
	}
	status, subject, thumb := strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1]), strings.TrimSpace(lines[2])
	if status != "Valid" || subject == "" {
		// A signature that does not verify names nobody we can trust.
		return Identity{}
	}
	return Identity{Signed: true, Subject: subject, Publisher: SubjectName(subject), Thumbprint: strings.ToUpper(thumb)}
}

// SubjectName is the organisation of an X.500 subject, or its common name
// when it has none: "CN=Zoom Video Communications, Inc., O=Zoom Video
// Communications, Inc., L=San Jose, S=California, C=US" gives "Zoom Video
// Communications, Inc.".
func SubjectName(subject string) string {
	fields := splitDN(subject)
	if v := fields["O"]; v != "" {
		return v
	}
	return fields["CN"]
}

// splitDN splits a distinguished name on the commas that start a new
// attribute (a value may contain ", Inc.").
func splitDN(dn string) map[string]string {
	out := map[string]string{}
	key := ""
	var val strings.Builder
	flush := func() {
		if key != "" {
			out[strings.ToUpper(strings.TrimSpace(key))] = strings.Trim(strings.TrimSpace(val.String()), `"`)
		}
		val.Reset()
	}
	for _, part := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(part, "=")
		if ok && isAttrName(strings.TrimSpace(k)) {
			flush()
			key = k
			val.WriteString(v)
			continue
		}
		val.WriteString("," + part)
	}
	flush()
	return out
}

func isAttrName(k string) bool {
	if k == "" || len(k) > 16 {
		return false
	}
	for _, r := range k {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.') {
			return false
		}
	}
	return true
}

// ParseDpkgSearch reads `dpkg-query -S <path>`: "pkg[:arch][, pkg2]: /path".
func ParseDpkgSearch(out string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	pkgs, _, ok := strings.Cut(line, ": ")
	if !ok || strings.HasPrefix(line, "dpkg-query:") {
		return ""
	}
	first, _, _ := strings.Cut(pkgs, ",")
	name, _, _ := strings.Cut(strings.TrimSpace(first), ":")
	return name
}

// ParseRPMOwner reads `rpm -qf --qf '%{NAME}\t%{VENDOR}\n' <path>`.
func ParseRPMOwner(out string) (pkg, vendor string) {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if strings.Contains(line, "is not owned by any package") || strings.HasPrefix(line, "error:") {
		return "", ""
	}
	name, v, _ := strings.Cut(line, "\t")
	if v == "(none)" {
		v = ""
	}
	return strings.TrimSpace(name), strings.TrimSpace(v)
}

// MaintainerName drops the address from a Debian maintainer field.
func MaintainerName(m string) string {
	if i := strings.Index(m, "<"); i > 0 {
		return strings.TrimSpace(m[:i])
	}
	return strings.TrimSpace(m)
}
