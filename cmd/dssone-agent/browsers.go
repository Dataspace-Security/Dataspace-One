package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/browserinstall"
)

// The browser half of install and uninstall: the DSS ONE extension's native
// host, and on a system install its force-install policy. See
// internal/agent/browserinstall for what that does and does not achieve on
// each platform.
//
// Never fatal. The agent is installed and running by the time this runs, and
// an MSI that rolled back a working agent because a browser's policy key was
// not writable would leave the machine with less protection, not more. What
// was not done is logged, and the heartbeat reports what is in place.

const extensionUpdateURLUsage = `the DSS ONE extension's update manifest, https://<console>/downloads/extension/update.xml, ` +
	`written into Chrome and Edge's force-install policy (or set DSSONE_EXTENSION_UPDATE_URL; ` +
	`"none" writes no policy). Remembered for later installs`

// browserOptions describes this machine for browserinstall. exe is the
// installed agent binary; dssone-browser-host is expected beside it.
func browserOptions(exe string, user bool, updateURL string) browserinstall.Options {
	o := browserinstall.Options{
		GOOS:        runtime.GOOS,
		HostPath:    browserinstall.HostPathFor(runtime.GOOS, exe),
		ManifestDir: filepath.Dir(exe),
		UpdateURL:   updateURL,
	}
	if user {
		o.Scope = browserinstall.User
		o.Home, _ = os.UserHomeDir()
	}
	return o
}

// resolveUpdateURL picks the update URL: the flag, else the environment, else
// what an earlier install recorded. "none" is an explicit no.
func resolveUpdateURL(flagValue, dataDir string) string {
	u := strings.TrimSpace(flagValue)
	if u == "" {
		u = strings.TrimSpace(os.Getenv("DSSONE_EXTENSION_UPDATE_URL"))
	}
	if u == "" {
		return browserinstall.SavedUpdateURL(dataDir)
	}
	if strings.EqualFold(u, "none") {
		return ""
	}
	return u
}

func installBrowsers(env browserinstall.Env, exe, dataDir string, user bool, updateFlag string, log *slog.Logger) {
	u := resolveUpdateURL(updateFlag, dataDir)
	if err := browserinstall.ValidateUpdateURL(u); err != nil {
		log.Warn("browser extension: not writing policy", "err", err)
		u = ""
	}
	r, err := browserinstall.Install(env, browserOptions(exe, user, u))
	if err != nil {
		log.Warn("browser extension: setup did not finish", "err", err)
	}
	if strings.EqualFold(strings.TrimSpace(updateFlag), "none") || u != "" {
		if serr := browserinstall.SaveUpdateURL(dataDir, u); serr != nil {
			log.Warn("browser extension: could not record the update URL", "err", serr)
		}
	}
	log.Info("browser extension", "extension_id", browserinstall.ExtensionID,
		"force_install_policy", joinBrowsers(r.Policy), "native_host", joinBrowsers(r.NativeHost),
		"update_url", u)
	for _, n := range r.Notes {
		log.Warn("browser extension: " + n)
	}
}

func uninstallBrowsers(env browserinstall.Env, exe string, user bool, log *slog.Logger) {
	if err := browserinstall.Uninstall(env, browserOptions(exe, user, "")); err != nil {
		log.Warn("browser extension: not everything was removed", "err", err)
		return
	}
	log.Info("browser extension: native host and force-install policy removed")
}

func joinBrowsers(bs []browserinstall.Browser) string {
	if len(bs) == 0 {
		return "none"
	}
	s := make([]string, len(bs))
	for i, b := range bs {
		s[i] = string(b)
	}
	return strings.Join(s, ",")
}
