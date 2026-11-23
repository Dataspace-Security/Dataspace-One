//go:build darwin

package verdict

import (
	"os/user"
	"sync"
)

// PlatformEnrich returns the macOS enrichment: the extension reports the
// process's effective uid in SID, and this fills User from it.
//
// NOT VERIFIED ON macOS. Without cgo, os/user reads only /etc/passwd, which
// on macOS lists system accounts and not directory users; for those User
// stays empty and the decision loop falls back to its default user.
func PlatformEnrich() func(Request) Request {
	var (
		mu    sync.Mutex
		names = map[string]string{}
	)
	lookup := func(uid string) string {
		mu.Lock()
		defer mu.Unlock()
		if v, ok := names[uid]; ok {
			return v
		}
		v := ""
		if u, err := user.LookupId(uid); err == nil {
			v = u.Username
		}
		if len(names) < 4096 {
			names[uid] = v
		}
		return v
	}
	return func(r Request) Request { return enrichUID(r, lookup) }
}
