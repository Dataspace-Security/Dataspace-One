// Package coverage answers, for one device or a whole fleet, "is this machine
// protected the way the console says it is, and if not, what do I do about it".
//
// Two questions live here:
//
//   - Gaps (this file): the facts each agent already reports on its heartbeat
//     -- extension, enforcement hook, user-mode install, transport, content
//     pack, last check-in -- turned into a short list of named problems, each
//     with a plain-words fix. One derivation serves the device page, the
//     Devices filter, Home's "Needs you" and the alert sweep, so the four can
//     never disagree about which devices have a gap.
//   - Effective policy (effective.go): which rules in the bundle a device runs
//     actually apply to it, and why.
//
// Nothing here watches people. Every input is a fact about a machine's agent,
// reported by the agent about itself; no activity, process or browsing data
// is read.
package coverage

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Gap kinds. Stable identifiers: they are stored in device_coverage_alerts.gaps
// and the console keys its filter on them.
const (
	// The device has not checked in for longer than the tenant allows. Every
	// other fact about it is as old as its last heartbeat, so when this is set
	// it is the only gap reported: the rest are stale, and the fix is the same.
	GapSilent = "silent"
	// The browser extension is not reporting. Uploads and pastes in the
	// browser -- the channel most data leaves by -- are not inspected.
	GapExtension = "extension_missing"
	// Installed for one user without administrator rights.
	GapUserMode = "user_mode"
	// Not verifying the control plane's certificate.
	GapInsecure = "insecure_transport"
	// Handed a detection content pack and refused it.
	GapContentRejected = "content_rejected"
	// Set to enforce, but no enforcement hook is attached, so file and USB
	// operations fail open.
	GapCannotBlock = "cannot_block"
	// Set to enforce on a platform whose enforcement hook does not exist yet
	// (macOS). Distinct from GapCannotBlock because there is nothing to fix on
	// the machine.
	GapPlatformCannotBlock = "platform_cannot_block"
	// No live policy can apply to this device at all: it has a place in the
	// fleet but nothing has been published for its scope, or every policy in
	// its bundle is off. It is a coverage gap, not a health one -- the device
	// is fine, the tenant has not told it what to protect.
	GapNoPolicies = "no_policies"
	// The agent found no tesseract on the machine, so text in scanned images
	// and image-only PDFs is not read. Severity "info": OCR is optional, so
	// this is shown and counted but never alerted on, and it does not make a
	// device one "with gaps" (Actionable).
	GapOCRUnavailable = "ocr_unavailable"
	// The agent let operations through, or lost what it decided, without a
	// verdict reaching the console: evaluation errors, events that never
	// reached the spool, enforcement that failed open, browser checks made
	// while the extension could not reach the agent (0403).
	GapUncheckedActivity = "unchecked_activity"
	// Two machines report under this device's identity: a VM clone or a
	// disk image made after enrolment (0404, PRD 32).
	GapIdentityCopied = "identity_copied"
	// The device missed three check-ins without saying it was going to sleep
	// or shutting down, on a machine whose agent would have said so -- or it
	// said its agent was being stopped while the machine stayed up. Reported
	// within minutes, long before GapSilent: an agent killed, uninstalled
	// without the code, or cut off from the server (0405).
	GapMissedCheckins = "missed_checkins"
	// The device's decisions where someone waits -- a file write the shim
	// holds, a browser upload -- are slow: the 95th percentile is over the
	// PRD's 100 ms (info) or over half a second, which people feel (warning).
	GapSlowDecisions = "slow_decisions"
	// The device was split from another as a clone and given its own
	// identity (0407, PRD 32). Informational, for a week: worth knowing when
	// a fleet grows by a pool overnight, not a problem.
	GapCloned = "cloned"
	// The agent is older than the minimum supported version -- the
	// platform's or the tenant's, whichever is newer (0471). It is told on
	// every heartbeat to update; until it does it may lack fixes the
	// rest of the fleet has.
	GapUnsupportedAgent = "unsupported_agent"

	// An antivirus the agent can read (Microsoft Defender on Windows) does
	// not exclude the agent's program or data folder (Rule 22, 0481). The two
	// then inspect each other's file reads: slower decisions, and a risk the
	// antivirus flags or quarantines the agent.
	GapAVExclusionMissing = "av_exclusion_missing"
)

// clonedWindow is how long GapCloned is shown after the split.
const clonedWindow = 7 * 24 * time.Hour

// Decision-latency thresholds for GapSlowDecisions, and the fewest samples
// a percentile is trusted on.
const (
	DecisionTargetMs  = 100
	DecisionSlowMs    = 500
	decisionMinSample = 50
)

// slowDecisionsGap is GapSlowDecisions for a device's reported p95, or nil.
func slowDecisionsGap(d store.DeviceCoverage) *Gap {
	if d.DecisionSamples < decisionMinSample || d.DecisionP95Ms <= DecisionTargetMs {
		return nil
	}
	g := Gap{
		Kind: GapSlowDecisions, Severity: SeverityInfo,
		Title:  fmt.Sprintf("Blocking decisions take %d ms (95th percentile)", d.DecisionP95Ms),
		Detail: fmt.Sprintf("Over the last %d decisions someone waited on, 1 in 20 took longer than %d ms; the target is under %d ms.", d.DecisionSamples, d.DecisionP95Ms, DecisionTargetMs),
		Fix:    "Usually large files, many detectors or a slow disk. Check the machine's load, and whether a policy inspects channels it does not need to.",
	}
	if d.DecisionP95Ms > DecisionSlowMs {
		g.Severity = "warning"
		g.Detail += " At this speed people notice the wait when saving or uploading."
	}
	return &g
}

// MissedBeats is how many check-ins a device may miss before
// GapMissedCheckins (PRD Part I: alert after three missed heartbeats), and
// missedGrace the allowance on top for a slow network.
const (
	MissedBeats = 3
	missedGrace = time.Minute
)

// jitterShare is the agent's per-beat jitter (+/-20%, internal/agent jitter).
// Three beats that each land late by the full share are three fifths of a
// beat late in all, so that much is allowed on top of the beats themselves:
// otherwise a healthy agent at the unlucky end of its jitter would be
// reported as missing.
const jitterShare = 5 // 1/5 = 20%

// defaultHeartbeat is the interval assumed for an agent that did not report
// its own: config.DefaultHeartbeatInterval and agentapi.HeartbeatInterval.
const defaultHeartbeat = 5 * time.Minute

// MissedAfter is how long a device may be quiet before it has missed
// MissedBeats check-ins, by its own interval. At the five-minute default that
// is 15 minutes of beats, 3 of jitter and 1 of grace: 19 minutes.
func MissedAfter(d store.DeviceCoverage) time.Duration {
	every := time.Duration(d.HeartbeatSeconds) * time.Second
	if every <= 0 {
		every = defaultHeartbeat
	}
	beats := MissedBeats * every
	return beats + beats/jitterShare + missedGrace
}

// missedCheckinsGap is GapMissedCheckins for a device quiet for `quiet`, or
// nil when its silence is expected: a goodbye for sleep or shutdown, a
// machine that may sleep unannounced, or not yet three beats.
func missedCheckinsGap(d store.DeviceCoverage, quiet time.Duration) *Gap {
	if quiet <= MissedAfter(d) {
		return nil
	}
	switch d.DepartureReason {
	case "sleep", "shutdown":
		return nil
	case "stopped":
		return &Gap{
			Kind: GapMissedCheckins, Severity: "critical",
			Title:  fmt.Sprintf("Agent stopped %s ago while the machine stayed on", ago(quiet)),
			Detail: "The agent said it was being stopped -- a service stop, an uninstall or an update restart -- and has not come back. Until it does, nothing on this machine is inspected or blocked.",
			Fix:    "Find out who stopped the service. If it was an update that failed, reinstall the agent; if it was a person, check the uninstall and tamper records on this device.",
		}
	}
	if !d.AnnouncesDeparture {
		return nil
	}
	return &Gap{
		Kind: GapMissedCheckins, Severity: "warning",
		Title:  fmt.Sprintf("Missed %d check-ins (%s)", MissedBeats, ago(quiet)),
		Detail: "This machine's agent says goodbye before it sleeps or shuts down, and it did not: it was stopped, killed, or cut off from this server without warning. It keeps enforcing its last policy if it is still running, but nothing reaches the console.",
		Fix:    "Check the machine is on and the agent service is running, and that nothing between it and this server (firewall, proxy) blocks it. If it was taken off the network on purpose, no action is needed.",
	}
}

// identityCopyWindow is how long a copy's last report keeps the gap open.
// The original keeps beating without the flag, so the gap follows the
// copy's reports rather than the latest beat.
const identityCopyWindow = 7 * 24 * time.Hour

// SeverityInfo marks a gap that is a fact worth showing rather than a
// problem: it is left out of alerts and of the "with gaps" count.
const SeverityInfo = "info"

// Kinds lists every gap kind in the order they are shown.
var Kinds = []string{
	GapSilent, GapMissedCheckins, GapUnsupportedAgent, GapIdentityCopied, GapNoPolicies, GapCannotBlock, GapPlatformCannotBlock,
	GapInsecure, GapContentRejected, GapUncheckedActivity, GapSlowDecisions, GapExtension, GapUserMode, GapAVExclusionMissing, GapOCRUnavailable, GapCloned,
}

// Actionable is the gaps that are problems, without the informational ones.
func Actionable(gaps []Gap) []Gap {
	var out []Gap
	for _, g := range gaps {
		if g.Severity != SeverityInfo {
			out = append(out, g)
		}
	}
	return out
}

// Gap is one coverage problem on one device.
type Gap struct {
	Kind string `json:"kind"`
	// Severity is "critical" for a device that is worse off than the console
	// suggests (it cannot block, it can be redirected, it refused content),
	// "warning" for one that is covered less than fully.
	Severity string `json:"severity"`
	// Title is a few words, Detail a sentence of consequence, Fix what to do.
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// Options are the tenant's settings the derivation reads.
type Options struct {
	// SilentAfter is how long a device may go without checking in.
	SilentAfter time.Duration
	// HasPolicy, when set, says whether at least one live policy applies to the
	// device -- read from the bundles it is due, by the caller, which alone
	// knows about the published scopes. A device with none gets the
	// GapNoPolicies gap. Left nil (the gap tests, the sweep's old callers)
	// the fact is not derived, so no policy-based gap is invented.
	HasPolicy func(d store.DeviceCoverage) bool
	// MinAgentVersion is the minimum supported agent version in effect for
	// the tenant (agentversion.EffectiveMinimum); "" for none.
	MinAgentVersion string
}

// DefaultOptions is the derivation for a tenant that has not chosen.
func DefaultOptions() Options {
	return Options{SilentAfter: store.DefaultSilentHours * time.Hour}
}

// OptionsFor turns stored settings into Options.
func OptionsFor(s store.CoverageSettings) Options {
	h := s.SilentHours
	if h <= 0 {
		h = store.DefaultSilentHours
	}
	return Options{SilentAfter: time.Duration(h) * time.Hour,
		MinAgentVersion: agentversion.EffectiveMinimum(agentversion.PlatformMinimum(), s.MinAgentVersion)}
}

// unsupportedAgentGap is GapUnsupportedAgent for a device below the minimum,
// or nil.
func unsupportedAgentGap(d store.DeviceCoverage, minimum string) *Gap {
	if !agentversion.Unsupported(d.AgentVersion, minimum) {
		return nil
	}
	running := d.AgentVersion
	if running == "" {
		running = "an unreported version"
	}
	return &Gap{
		Kind: GapUnsupportedAgent, Severity: "critical",
		Title:  fmt.Sprintf("Unsupported agent (%s, minimum %s)", running, minimum),
		Detail: "This agent is older than the minimum supported version. It keeps enforcing its policy, but it may be missing fixes and protections the rest of the fleet has, and it is being told to update on every check-in.",
		Fix:    "Make sure an agent update at or above the minimum is released to this device's ring (Settings > Agent updates). If it has been offered and not taken, check the device's update status for the reason; a deb or rpm install is updated by its package manager.",
	}
}

// Platform names as agents report them (Go's runtime.GOOS).
const (
	OSWindows = "windows"
	OSMac     = "darwin"
	OSLinux   = "linux"
)

// CanBlockOn reports whether an agent on this OS has an enforcement hook that
// exists to attach at all, and if not, why. See docs/ENFORCEMENT_SHIMS.md and
// deploy/shims/README.md: the Windows minifilter and the macOS Endpoint
// Security extension are source only -- never compiled, never signed, never
// loaded -- so their platforms record what a policy would do but cannot stop
// it. Linux blocks through fanotify in user mode, where no shim is needed.
func CanBlockOn(os string) (bool, string) {
	switch {
	case strings.EqualFold(os, OSMac):
		return false, "macOS agents cannot block file or USB operations yet: the Endpoint Security extension is not shipped. They record what a policy would do."
	case strings.EqualFold(os, OSWindows):
		return false, "Windows agents cannot block file, USB or share operations yet: the minifilter driver is source only and is not built or signed, so the agent records what a policy would do. Browser uploads and pastes are still stopped by the extension."
	default:
		return true, ""
	}
}

// noPoliciesGap is the gap a device gets when nothing published reaches it.
// It is a fact about the tenant's bundles, not about the agent's health, so it
// is derived even for a device that has never reported: an enrolled machine
// with nothing published for its scope is not covered, whatever it reports.
func noPoliciesGap() Gap {
	return Gap{
		Kind: GapNoPolicies, Severity: "warning",
		Title:  "No live policies apply",
		Detail: "Nothing published reaches this device the way it is scoped and in its mode: a policy would not fire on it.",
		Fix:    "Switch on a policy that covers this device's channels and publish it from Policies.",
	}
}

// Derive lists a device's coverage gaps, most serious first. A retired device
// has none: it is out of the fleet. A device that enrolled moments ago and has
// not reported yet has none until it is overdue.
func Derive(d store.DeviceCoverage, now time.Time, opt Options) []Gap {
	if d.Retired || d.Uninstalled {
		// Retired, or removed with the uninstall code (the tombstone): out of
		// the fleet, not a coverage gap -- in particular not "silent".
		return nil
	}
	if opt.SilentAfter <= 0 {
		opt.SilentAfter = DefaultOptions().SilentAfter
	}
	if opt.HasPolicy == nil {
		// The caller did not say what is published, so no policy gap is
		// invented: the sweep and the gap tests leave this nil.
		opt.HasPolicy = func(store.DeviceCoverage) bool { return true }
	}
	hasPolicy := opt.HasPolicy(d)

	last := d.LastSeenAt
	if last == nil {
		if now.Sub(d.EnrolledAt) <= opt.SilentAfter {
			return nil
		}
		return []Gap{{
			Kind: GapSilent, Severity: "warning",
			Title:  "Never checked in",
			Detail: fmt.Sprintf("Enrolled %s ago and has not reported since, so nothing on it is known to be protected.", ago(now.Sub(d.EnrolledAt))),
			Fix:    "Check the agent service is running on the machine and that it can reach this server. Re-run the installer if it was removed.",
		}}
	}
	if gap := now.Sub(*last); gap > opt.SilentAfter {
		// A silent device's other facts are as old as its last heartbeat, so
		// only the silence is reported, even a fact like "no policy" that
		// does not come from the heartbeat: the machine is not in the fleet
		// the console can act on until it checks in again.
		return []Gap{{
			Kind: GapSilent, Severity: "warning",
			Title:  fmt.Sprintf("Silent for %s", ago(gap)),
			Detail: "It keeps enforcing the policy it last received, but nothing it saw since has reached the console, and everything else shown about it is as old as its last check-in.",
			Fix:    "If the machine is in use, check the agent service is running and that the machine can reach this server. If it was decommissioned, retire it.",
		}}
	}

	var gaps []Gap
	// Quiet past three of its own beats, within the silent threshold: the
	// short-range alarm. Ahead of everything else -- the rest is minutes old
	// and the machine may no longer be protected at all.
	if g := missedCheckinsGap(d, now.Sub(*last)); g != nil {
		gaps = append(gaps, *g)
	}
	// Read from the check-in itself, not the health report, so an agent too
	// old to report health is still called unsupported.
	if g := unsupportedAgentGap(d, opt.MinAgentVersion); g != nil {
		gaps = append(gaps, *g)
	}
	if !hasPolicy {
		// The no-policy gap comes first: it outranks the health gaps, the
		// way the silent gap does.
		gaps = append(gaps, noPoliciesGap())
	}
	if d.HealthReportedAt == nil {
		// Checked in without health (an agent too old to send it): the health
		// columns are defaults, and reporting them as gaps would be inventing.
		// The no-policy gap is not a health column; it still stands.
		return gaps
	}

	if d.Mode == "enforce" && !d.ShimHealthy {
		if ok, why := CanBlockOn(d.OS); !ok {
			gaps = append(gaps, Gap{
				Kind: GapPlatformCannotBlock, Severity: "warning",
				Title:  "Set to enforce, but the platform cannot block yet",
				Detail: why + " Browser uploads and pastes can still be stopped through the extension.",
				Fix:    "Nothing to fix on the machine. Set it to monitor so the console does not claim it blocks, or accept that it records only.",
			})
		} else {
			gaps = append(gaps, Gap{
				Kind: GapCannotBlock, Severity: "critical",
				Title:  "Set to enforce, but cannot block",
				Detail: "No enforcement hook is attached, so the agent fails open: file and USB operations go ahead and are only recorded. Browser uploads and pastes can still be stopped through the extension.",
				Fix:    cannotBlockFix(d),
			})
		}
	}
	if d.InsecureTransport {
		gaps = append(gaps, Gap{
			Kind: GapInsecure, Severity: "critical",
			Title:  "Not verifying this server's certificate",
			Detail: "Installed with -insecure. Its events go to whatever answers, and whatever answers can switch its enforcement off while the console shows it enforcing.",
			Fix:    "Re-enrol it without -insecure once this server has a certificate the machine trusts.",
		})
	}
	if d.ContentRejected {
		gaps = append(gaps, Gap{
			Kind: GapContentRejected, Severity: "critical",
			Title:  "Refused the detection content",
			Detail: "It was sent a content pack that did not verify and is running the detectors built into its agent. On one machine that is a damaged file; on several it is a distribution path someone has interfered with.",
			Fix:    "Check the content pack on the server, then restart the agent so it fetches the pack again.",
		})
	}
	if d.IdentityCopyReportedAt != nil && now.Sub(*d.IdentityCopyReportedAt) < identityCopyWindow {
		gaps = append(gaps, Gap{
			Kind: GapIdentityCopied, Severity: "critical",
			Title:  "Two machines share this device's identity",
			Detail: "An agent on another machine is using this device's certificate: the agent's data directory was copied by a VM clone or a disk image made after enrolment. Their events and health are mixed under this one device.",
			Fix:    "On the copy, stop the agent, delete identity.json in its data directory and enrol it with a new token. For golden images, install the agent without enrolling and enrol each copy at first boot.",
		})
	}
	if g, ok := uncheckedGap(d); ok {
		gaps = append(gaps, g)
	}
	if g := slowDecisionsGap(d); g != nil {
		gaps = append(gaps, *g)
	}
	if d.ClonedFrom != nil && now.Sub(d.EnrolledAt) < clonedWindow {
		from := d.ClonedFromHostname
		if from == "" {
			from = "a device since removed"
		}
		gaps = append(gaps, Gap{
			Kind: GapCloned, Severity: SeverityInfo,
			Title:  "Cloned from " + from,
			Detail: "This machine was copied from another enrolled device (a VM clone or disk image) and was given its own identity on its first start. It took the original's group and mode.",
			Fix:    "Nothing to fix. If clones should not join this workspace, retire this device and build images in golden-image mode.",
		})
	}
	if !d.ExtensionOK {
		if g, ok := extensionGap(d); ok {
			gaps = append(gaps, g)
		}
	}
	if d.UserMode {
		gaps = append(gaps, Gap{
			Kind: GapUserMode, Severity: "warning",
			Title:  "Installed for one user only",
			Detail: "Installed without administrator rights: it runs only while that person is signed in, sees only their files, and they can stop it.",
			Fix:    "Reinstall as administrator (the MSI, or the installer run elevated) for full coverage.",
		})
	}
	if g := avExclusionGap(d); g != nil {
		gaps = append(gaps, *g)
	}
	if d.OCR == "unavailable" {
		gaps = append(gaps, Gap{
			Kind: GapOCRUnavailable, Severity: SeverityInfo,
			Title:  "OCR unavailable",
			Detail: "Tesseract is not installed, so text in scanned images and image-only PDFs is not read: a photographed ID card or a scanned statement passes as an image.",
			Fix:    "Install tesseract on the machine (the tesseract-ocr package, or Homebrew's tesseract on macOS, or the UB Mannheim build on Windows); the agent finds it on its next start.",
		})
	}
	return gaps
}

// cannotBlockFix is the fix for a device that is set to enforce where its
// platform can block at all -- Linux, through fanotify. Platforms whose hook
// does not exist yet take the platform_cannot_block gap instead: there is
// nothing to fix on the machine until the shim ships.
func cannotBlockFix(d store.DeviceCoverage) string {
	switch strings.ToLower(d.OS) {
	case OSLinux:
		if d.UserMode {
			return "Linux blocks through fanotify, which needs the agent running as root. Reinstall it as a system service."
		}
		return "Linux blocks through fanotify: check the agent runs as root and the kernel allows fanotify permission events, then restart the agent. Or set the device to monitor so the console does not claim it blocks."
	}
	return "Check the enforcement hook installed with the agent, then restart it. Or set the device to monitor so the console does not claim it blocks."
}

// extensionGap reports a missing extension, unless the device's software
// inventory says there is no browser on it to put one in. Only an inventory
// that was actually reported can say that: no inventory says nothing.
func extensionGap(d store.DeviceCoverage) (Gap, bool) {
	browsers := Browsers(d.Browsers)
	if d.SoftwareReportedAt != nil && len(browsers) == 0 {
		return Gap{}, false
	}
	detail := "Uploads and pastes in the browser -- the way most data leaves -- are not inspected on this machine."
	fix := "Install the DSS ONE extension in every browser on the machine (deploy it by group policy or MDM so users cannot remove it), and check it is enabled."
	if len(browsers) > 0 {
		fix = fmt.Sprintf("Its software inventory lists %s. Install the DSS ONE extension in each (by group policy or MDM so users cannot remove it), and check it is enabled.",
			joinWords(browsers))
	}
	if hint := installHint(d); hint != "" {
		fix = hint
	}
	return Gap{Kind: GapExtension, Severity: "warning",
		Title: "Browser extension not reporting", Detail: detail, Fix: fix}, true
}

// installHint is the fix when the agent has said what it found set up for
// the extension, which is more specific than "install it": the commonest
// reason on Windows is a machine on which Chrome and Edge ignore the policy.
// Empty when the agent has not said, or nothing here explains it.
func installHint(d store.DeviceCoverage) string {
	b := d.BrowserInstall
	if b == nil {
		return ""
	}
	var parts []string
	switch {
	case b.UserScope:
		parts = append(parts, "This is a per-user install, which cannot write browser policy: deploy the extension by group policy or MDM.")
	case len(b.Policy) == 0 && strings.EqualFold(d.OS, OSMac):
		parts = append(parts, "No force-install policy names the extension. On macOS it comes from a configuration profile: push dssone-extension.mobileconfig from your MDM.")
	case len(b.Policy) == 0:
		parts = append(parts, "No force-install policy names the extension. Reinstall the agent with the one-line installer or the MSI with EXTENSION_UPDATE_URL set, or deploy it by group policy.")
	case strings.EqualFold(d.OS, OSWindows) && b.Managed == "no":
		parts = append(parts, fmt.Sprintf("Not domain/MDM-managed: Chrome ignores off-store force-install (and so does Edge), so the policy for %s has no effect on this machine. Use the Chrome Web Store listing (pending) or enrol the machine (Active Directory, Entra ID, Intune or Chrome Browser Cloud Management).",
			joinWords(titled(b.Policy))))
	case strings.EqualFold(d.OS, OSWindows) && b.Managed == "":
		parts = append(parts, fmt.Sprintf("The force-install policy is in place for %s. If this machine is not domain- or MDM-managed, Chrome and Edge ignore it: use the Chrome Web Store listing (pending) or enrol the machine.",
			joinWords(titled(b.Policy))))
	}
	if len(b.NativeHost) == 0 {
		parts = append(parts, "The native host is not registered with any browser, so even an installed extension cannot reach the agent: reinstall the agent as administrator.")
	}
	return strings.Join(parts, " ")
}

// titled turns reported browser names ("chrome") into the ones people use.
func titled(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		switch strings.ToLower(n) {
		case "chrome":
			out = append(out, "Chrome")
		case "edge":
			out = append(out, "Edge")
		case "chromium":
			out = append(out, "Chromium")
		case "brave":
			out = append(out, "Brave")
		default:
			out = append(out, n)
		}
	}
	return out
}

// Browsers picks the web browsers out of inventory names, as short names
// ("Chrome", "Edge"), without duplicates. Runtimes and helpers that share a
// browser's name -- Edge WebView2, Chrome Remote Desktop, driver packages --
// are not browsers a person types into.
func Browsers(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		l := strings.ToLower(n)
		if strings.Contains(l, "webview") || strings.Contains(l, "remote desktop") ||
			strings.Contains(l, "driver") || strings.Contains(l, "update") ||
			strings.Contains(l, "helper") || strings.Contains(l, "maintenance") {
			continue
		}
		var short string
		switch {
		case strings.Contains(l, "edge"):
			short = "Edge"
		case strings.Contains(l, "chromium"):
			short = "Chromium"
		case strings.Contains(l, "chrome"):
			short = "Chrome"
		case strings.Contains(l, "firefox"):
			short = "Firefox"
		case strings.Contains(l, "brave"):
			short = "Brave"
		case strings.Contains(l, "opera"):
			short = "Opera"
		case strings.Contains(l, "vivaldi"):
			short = "Vivaldi"
		default:
			continue
		}
		if !seen[short] {
			seen[short] = true
			out = append(out, short)
		}
	}
	sort.Strings(out)
	return out
}

// KindsOf returns a gap list's kinds, for storage and comparison.
func KindsOf(gaps []Gap) []string {
	out := make([]string, len(gaps))
	for i, g := range gaps {
		out[i] = g.Kind
	}
	return out
}

// Label is a gap kind in a few words, for a notification line or a count.
func Label(kind string) string {
	switch kind {
	case GapSilent:
		return "not checking in"
	case GapExtension:
		return "browser extension not reporting"
	case GapUserMode:
		return "installed for one user only"
	case GapInsecure:
		return "not verifying the server's certificate"
	case GapContentRejected:
		return "refused detection content"
	case GapNoPolicies:
		return "no live policies apply"
	case GapCannotBlock:
		return "set to enforce but cannot block"
	case GapPlatformCannotBlock:
		return "set to enforce where the platform cannot block yet"
	case GapOCRUnavailable:
		return "OCR unavailable"
	case GapAVExclusionMissing:
		return "Antivirus does not exclude DSS One"
	case GapUncheckedActivity:
		return "activity went unchecked"
	case GapIdentityCopied:
		return "identity copied to another machine"
	case GapMissedCheckins:
		return "missed check-ins"
	case GapSlowDecisions:
		return "slow blocking decisions"
	case GapCloned:
		return "cloned from another device"
	case GapUnsupportedAgent:
		return "unsupported agent version"
	}
	return kind
}

func ago(d time.Duration) string {
	switch {
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

func joinWords(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// uncheckedGap reports activity the agent let through, or decided and then
// lost, since it started (0403). Watch overflows are not counted: each is
// followed by a rescan, so nothing goes unchecked.
func uncheckedGap(d store.DeviceCoverage) (Gap, bool) {
	var parts []string
	add := func(n int64, one, many string) {
		if n > 0 {
			w := many
			if n == 1 {
				w = one
			}
			parts = append(parts, fmt.Sprintf("%d %s", n, w))
		}
	}
	add(d.VerdictFailOpen, "operation allowed without a decision", "operations allowed without a decision")
	add(d.BrowserMissed, "browser check allowed while the extension could not reach the agent", "browser checks allowed while the extension could not reach the agent")
	add(d.EvalErrors, "observation that could not be evaluated", "observations that could not be evaluated")
	add(d.SpoolWriteFailures, "decided event that could not be saved", "decided events that could not be saved")
	if len(parts) == 0 {
		return Gap{}, false
	}
	return Gap{
		Kind: GapUncheckedActivity, Severity: "warning",
		Title:  "Activity went unchecked",
		Detail: "Since the agent started: " + strings.Join(parts, "; ") + ". Those operations went ahead and the console has no record of what they contained.",
		Fix:    "Usually an overloaded machine or a full disk. Check free space and the agent log; if the count keeps rising, collect the log and contact support.",
	}, true
}

// avExclusionGap is GapAVExclusionMissing when a security product the agent
// could read says it does not exclude the agent's folders (Rule 22). Only a
// known "missing" counts: products whose exclusions cannot be read from the
// device are never a gap, and DSS One never changes their settings.
func avExclusionGap(d store.DeviceCoverage) *Gap {
	for _, p := range d.SecurityProducts {
		if p.Exclusions != protocol.ExclusionsMissing {
			continue
		}
		what := "the agent's folders"
		if len(p.Missing) > 0 {
			what = strings.Join(p.Missing, " and ")
		}
		return &Gap{
			Kind: GapAVExclusionMissing, Severity: "warning",
			Title:  p.Name + " does not exclude DSS One",
			Detail: p.Name + " is scanning " + what + ". It and the agent then inspect each other's file reads, which slows decisions and risks the agent being flagged or quarantined.",
			Fix:    "Add the exclusions from Add devices, Antivirus and EDR exclusions (or docs/AV_EXCLUSIONS.md) through Intune, Group Policy or the product's console. DSS One does not change other products' settings.",
		}
	}
	return nil
}
