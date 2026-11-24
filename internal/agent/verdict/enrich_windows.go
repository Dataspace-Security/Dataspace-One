//go:build windows

package verdict

import (
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// PlatformEnrich returns the Windows enrichment: NT device paths to drive
// letters and UNC paths, and the requester's SID to DOMAIN\user.
//
// NOT VERIFIED ON WINDOWS: compiles for windows/amd64 and windows/386; the
// rewriting rules themselves are enrich.go, tested everywhere.
func PlatformEnrich() func(Request) Request {
	e := &winEnricher{accounts: map[string]string{}}
	return e.enrich
}

// deviceMapTTL bounds how stale the drive-letter table may be. A stick
// inserted a moment ago gets its letter within this long; until then its
// paths are reported in the \\?\GLOBALROOT form, which still opens.
const deviceMapTTL = 30 * time.Second

type winEnricher struct {
	mu       sync.Mutex
	devices  map[string]string
	loadedAt time.Time
	accounts map[string]string
}

func (e *winEnricher) enrich(r Request) Request {
	return enrichWindows(r, e.deviceMap(), e.account)
}

func (e *winEnricher) deviceMap() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.devices != nil && time.Since(e.loadedAt) < deviceMapTTL {
		return e.devices
	}
	m := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		name, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		// A multi-string; the first entry is the current target.
		m[drive] = windows.UTF16ToString(buf[:n])
	}
	e.devices, e.loadedAt = m, time.Now()
	return m
}

// account resolves a SID, caching failures too: a SID that does not resolve
// now (a deleted account, an unreachable domain) is not retried on every file
// operation.
func (e *winEnricher) account(sid string) string {
	e.mu.Lock()
	if v, ok := e.accounts[sid]; ok {
		e.mu.Unlock()
		return v
	}
	e.mu.Unlock()

	name := ""
	if s, err := windows.StringToSid(sid); err == nil {
		if acct, dom, _, err := s.LookupAccount(""); err == nil {
			name = acct
			if dom != "" {
				name = dom + `\` + acct
			}
		}
	}

	e.mu.Lock()
	if len(e.accounts) < 4096 {
		e.accounts[sid] = name
	}
	e.mu.Unlock()
	return name
}
