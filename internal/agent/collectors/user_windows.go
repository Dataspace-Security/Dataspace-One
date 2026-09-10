//go:build windows

package collectors

import (
	"os"
	"os/user"
	"strings"
)

// CurrentUser identifies who the agent is running as.
//
// A caveat worth stating: the agent runs as a service account, so this is not
// the interactive user whose files are moving. Attributing an event to
// SYSTEM would make every incident useless for triage, so the file collector
// prefers the owner of the watched profile directory. Attributing an operation
// to the user who actually performed it needs the process token behind the file
// handle, which is a kernel-mode question and lands with the minifilter in M2.
func CurrentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	domain := os.Getenv("USERDOMAIN")
	name := os.Getenv("USERNAME")
	switch {
	case domain != "" && name != "":
		return domain + `\` + name
	case name != "":
		return name
	default:
		return ""
	}
}

// ProfileOwner infers the interactive user from a watched path under
// C:\Users\<name>. Approximate, and better than reporting the service account.
func ProfileOwner(path string) string {
	normalized := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	const marker = `\users\`

	idx := strings.Index(normalized, marker)
	if idx < 0 {
		return ""
	}
	rest := path[idx+len(marker):]
	if cut := strings.IndexAny(rest, `\/`); cut >= 0 {
		rest = rest[:cut]
	}
	if strings.EqualFold(rest, "public") || strings.EqualFold(rest, "default") {
		return ""
	}
	return rest
}
