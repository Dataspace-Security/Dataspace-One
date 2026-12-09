//go:build darwin

package client

import (
	"context"
	"net/url"
	"os/exec"
	"sync"
	"time"
)

// The macOS system proxy, from `scutil --proxy` (the same dictionary
// CFNetworkCopySystemProxySettings returns), re-read at most once a minute.
// It holds both a fixed proxy and the auto-config URL or auto-discovery, as
// set in System Settings or pushed by a configuration profile.
func init() {
	var (
		mu      sync.Mutex
		cached  macProxy
		readAt  time.Time
		haveAny bool
	)
	current := func() macProxy {
		mu.Lock()
		defer mu.Unlock()
		if !haveAny || time.Since(readAt) > time.Minute {
			cached = readScutilProxy()
			readAt = time.Now()
			haveAny = true
		}
		return cached
	}
	systemProxyFor = func(target *url.URL) (*url.URL, error) {
		return current().proxyFor(target)
	}
	systemPAC = func() (string, bool) {
		m := current()
		return m.pacURL, m.autoDetect
	}
}

func readScutilProxy() macProxy {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return macProxy{}
	}
	return parseScutilProxy(string(out))
}
