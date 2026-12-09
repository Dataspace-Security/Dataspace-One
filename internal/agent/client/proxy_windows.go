//go:build windows

package client

import (
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

// The WinHTTP proxy, re-read at most once a minute so `netsh winhttp set
// proxy` (or a Group Policy refresh) takes effect without restarting the
// service.
func init() {
	var (
		mu      sync.Mutex
		cached  winHTTPProxy
		readAt  time.Time
		haveAny bool
	)
	current := func() winHTTPProxy {
		mu.Lock()
		defer mu.Unlock()
		if !haveAny || time.Since(readAt) > time.Minute {
			cached = readWinHTTPProxy()
			if cached.pacURL == "" {
				cached.pacURL = readAutoConfigURL()
			}
			readAt = time.Now()
			haveAny = true
		}
		return cached
	}
	systemProxyFor = func(target *url.URL) (*url.URL, error) {
		return current().proxyFor(target)
	}
	systemPAC = func() (string, bool) {
		w := current()
		return w.pacURL, w.autoDetect
	}
}

func readWinHTTPProxy() winHTTPProxy {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections`,
		registry.QUERY_VALUE)
	if err != nil {
		return winHTTPProxy{direct: true}
	}
	defer k.Close()
	b, _, err := k.GetBinaryValue("WinHttpSettings")
	if err != nil {
		return winHTTPProxy{direct: true}
	}
	w, err := parseWinHTTPSettings(b)
	if err != nil {
		return winHTTPProxy{direct: true}
	}
	return w
}

// readAutoConfigURL is the machine-wide "Use automatic configuration script"
// address: the Group Policy value first, then the per-machine Internet
// Settings one (used when ProxySettingsPerUser is 0). The agent runs as
// LocalSystem, so a per-user setting in someone's HKCU is not its to follow.
func readAutoConfigURL() string {
	for _, path := range []string{
		`SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`,
	} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := k.GetStringValue("AutoConfigURL")
		k.Close()
		if v = strings.TrimSpace(v); err == nil && v != "" {
			return v
		}
	}
	return ""
}
