//go:build windows

package client

import (
	"net/url"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

// The WinHTTP proxy, re-read at most once a minute so `netsh winhttp set
// proxy` takes effect without restarting the service.
func init() {
	var (
		mu      sync.Mutex
		cached  winHTTPProxy
		readAt  time.Time
		haveAny bool
	)
	systemProxyFor = func(target *url.URL) (*url.URL, error) {
		mu.Lock()
		if !haveAny || time.Since(readAt) > time.Minute {
			cached = readWinHTTPProxy()
			readAt = time.Now()
			haveAny = true
		}
		w := cached
		mu.Unlock()
		return w.proxyFor(target)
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
