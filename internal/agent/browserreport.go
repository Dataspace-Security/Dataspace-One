package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browserinstall"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// browserProbeEvery bounds how often the heartbeat re-reads the browsers'
// policy and native host registration. Reading them is a few files and
// registry keys (and on Windows a domain-join query), cheap but not worth
// doing on every beat; a policy an administrator removes shows within this.
const browserProbeEvery = 15 * time.Minute

var browserProbe struct {
	sync.Mutex
	at    time.Time
	user  bool
	state *protocol.BrowserInstall
}

// browserInstallState is what the heartbeat reports about the extension's
// setup on this machine; see internal/agent/browserinstall.Probe.
func browserInstallState(user bool) *protocol.BrowserInstall {
	browserProbe.Lock()
	defer browserProbe.Unlock()
	if browserProbe.state != nil && browserProbe.user == user && time.Since(browserProbe.at) < browserProbeEvery {
		return browserProbe.state
	}
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	o := browserinstall.Options{
		GOOS:        runtime.GOOS,
		HostPath:    browserinstall.HostPathFor(runtime.GOOS, exe),
		ManifestDir: filepath.Dir(exe),
	}
	if user {
		o.Scope = browserinstall.User
		o.Home, _ = os.UserHomeDir()
	}
	s := browserinstall.Probe(browserinstall.DefaultEnv(), o)
	browserProbe.at, browserProbe.user, browserProbe.state = time.Now(), user, &s
	return &s
}
