package agent

import (
	"context"
	"encoding/json"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// No restart during a call or a presentation (PRD 43).
//
// Before it asks about a restart, or forces one, the manager checks whether
// the person is in a call or presenting, and if so waits busyRecheck and
// looks again, without using one of their deferrals. It waits at most
// maxBusyHold from the first time it held back: a machine that is "in a
// call" for a whole day is more likely an app holding a lock than a person
// talking, and the restart has a deadline.
//
//   - Windows: SHQueryUserNotificationState says busy, a full-screen
//     Direct3D app, presentation mode or quiet time (busy_windows.go).
//   - macOS: `pmset -g assertions` lists the power assertions every process
//     holds; a display-sleep assertion held by a conferencing or
//     presentation app means a call or a slideshow.
//   - Linux: logind's inhibitors (busctl ListInhibitors); an "idle" block
//     taken by a conferencing or presentation app, or by the desktop on
//     its behalf ("playing video", "presenting"), means the same.

const (
	busyRecheck = 15 * time.Minute
	maxBusyHold = 4 * time.Hour
)

// busyApps are the programs whose display or idle lock means a call or a
// presentation, matched case-insensitively against the process name.
var busyApps = []string{
	"zoom.us", "zoom", "cpthost", "microsoft teams", "msteams", "teams", "webex", "ciscowebex", "facetime",
	"slack", "skype", "gotomeeting", "goto", "bluejeans", "ringcentral", "jitsi", "discord",
	"keynote", "microsoft powerpoint", "powerpoint", "libreoffice impress", "soffice", "pdfpc", "obs",
}

func busyApp(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, a := range busyApps {
		if n == a || strings.HasPrefix(n, a+" ") || strings.HasSuffix(n, "/"+a) {
			return true
		}
	}
	return false
}

// pmsetLine matches one assertion line of `pmset -g assertions`:
//
//	pid 512(zoom.us): [0x0000...] 00:12:03 PreventUserIdleDisplaySleep named: "zoom.us is in a meeting"
var pmsetLine = regexp.MustCompile(`pid \d+\(([^)]+)\):\s*\[[^\]]*\]\s*\S+\s+(\w+)`)

// ParsePmsetAssertions reports a display-sleep assertion held by a busy app.
func ParsePmsetAssertions(out string) (bool, string) {
	for _, m := range pmsetLine.FindAllStringSubmatch(out, -1) {
		app, kind := m[1], m[2]
		if (kind == "PreventUserIdleDisplaySleep" || kind == "NoDisplaySleepAssertion") && busyApp(app) {
			return true, app + " is keeping the display awake (a call or a presentation)"
		}
	}
	return false, ""
}

// ParseInhibitors reads `busctl call ... ListInhibitors --json=short`: an
// array of [what, who, why, mode, uid, pid].
func ParseInhibitors(out []byte) (bool, string) {
	var doc struct {
		Data [][][]any `json:"data"`
	}
	if err := json.Unmarshal(out, &doc); err != nil || len(doc.Data) == 0 {
		return false, ""
	}
	for _, row := range doc.Data[0] {
		if len(row) < 4 {
			continue
		}
		what, _ := row[0].(string)
		who, _ := row[1].(string)
		why, _ := row[2].(string)
		mode, _ := row[3].(string)
		if mode != "block" || !strings.Contains(what, "idle") {
			continue
		}
		w := strings.ToLower(why)
		if busyApp(who) || strings.Contains(w, "call") || strings.Contains(w, "meeting") ||
			strings.Contains(w, "present") || strings.Contains(w, "screen shar") {
			return true, who + " is holding the screen awake (" + why + ")"
		}
	}
	return false, ""
}

// platformBusy is the default check for this OS.
func platformBusy(ctx context.Context, goos string, run cmdRunner) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch goos {
	case "windows":
		return windowsBusy()
	case "darwin":
		out, err := run(ctx, "/usr/bin/pmset", "-g", "assertions")
		if err != nil {
			return false, ""
		}
		return ParsePmsetAssertions(string(out))
	case "linux":
		out, err := run(ctx, "busctl", "call", "--json=short", "org.freedesktop.login1", "/org/freedesktop/login1",
			"org.freedesktop.login1.Manager", "ListInhibitors")
		if err != nil {
			return false, ""
		}
		return ParseInhibitors(out)
	}
	return false, ""
}

// busy runs the configured check, or this OS's.
func (m *Manager) busy(ctx context.Context) (bool, string) {
	if m.opt.Busy != nil {
		return m.opt.Busy(ctx)
	}
	return platformBusy(ctx, runtime.GOOS, systemRun)
}

// busyHold decides whether a restart waits for a call or presentation. It
// returns the time to wait until (zero: go ahead) and the new hold start.
func busyHold(busy bool, heldSince, now time.Time) (until, since time.Time) {
	if !busy {
		return time.Time{}, time.Time{}
	}
	if heldSince.IsZero() {
		heldSince = now
	}
	if now.Sub(heldSince) >= maxBusyHold {
		return time.Time{}, heldSince // held long enough: go ahead
	}
	return now.Add(busyRecheck), heldSince
}
