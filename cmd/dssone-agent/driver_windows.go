//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The enforcement minifilter (dssonefilter.sys, deploy/shims/windows). The
// MSI places it in <install>\driver only when a build carries the signed
// driver (Microsoft attestation-signed, with its catalog); `install` then puts
// it in the driver store as a primitive driver, and the agent loads it in
// enforce mode (verdict.RunFilterPort). Without it, Windows monitors.

const driverINF = "dssonefilter.inf"

func pnputil() string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "pnputil.exe")
}

// installEnforcementDriver adds the minifilter to the driver store when its
// signed files are beside the agent. Best effort: a driver Windows refuses
// (unsigned, wrong altitude) leaves the agent monitoring, and says so.
func installEnforcementDriver(exe string, log *slog.Logger) {
	dir := filepath.Join(filepath.Dir(exe), "driver")
	inf := filepath.Join(dir, driverINF)
	for _, f := range []string{inf, filepath.Join(dir, "dssonefilter.sys"), filepath.Join(dir, "dssonefilter.cat")} {
		if _, err := os.Stat(f); err != nil {
			return // this build carries no signed driver: monitor only
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, pnputil(), "/add-driver", inf, "/install").CombinedOutput() // #nosec G204 -- the system's pnputil and our own INF
	if err != nil {
		log.Warn("the enforcement driver was not installed; this machine monitors but cannot block file operations",
			"err", err, "pnputil", lastLine(out))
		return
	}
	log.Info("enforcement driver installed", "inf", inf)
}

// removeEnforcementDriver unloads the minifilter and removes it from the
// driver store (uninstall, not upgrade).
func removeEnforcementDriver(log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	fltmc := filepath.Join(os.Getenv("SystemRoot"), "System32", "fltmc.exe")
	_ = exec.CommandContext(ctx, fltmc, "unload", "dssonefilter").Run()       // #nosec G204 -- a fixed system tool
	out, err := exec.CommandContext(ctx, pnputil(), "/enum-drivers").Output() // #nosec G204 -- a fixed system tool
	if err != nil {
		return
	}
	for _, published := range publishedNames(out, driverINF) {
		if o, err := exec.CommandContext(ctx, pnputil(), "/delete-driver", published, "/uninstall", "/force").CombinedOutput(); err != nil { // #nosec G204 -- a name pnputil itself listed
			log.Warn("could not remove the enforcement driver", "inf", published, "err", err, "pnputil", lastLine(o))
		}
	}
}

// publishedNames reads `pnputil /enum-drivers` and returns the oemNN.inf
// names Windows published for the INF called original.
func publishedNames(out []byte, original string) []string {
	var names []string
	published := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "published name":
			published = v
		case "original name":
			if strings.EqualFold(v, original) && published != "" {
				names = append(names, published)
			}
		}
	}
	return names
}

func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
