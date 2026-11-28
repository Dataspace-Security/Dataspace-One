// Package tamper is the agent half of tamper protection: it holds the signed
// settings document the control plane sent, refuses unsigned changes to the
// fields it pins, checks uninstall codes offline, keeps the service hardened,
// and reports what it finds.
//
// The document is trusted only after it verifies under the bundle signing key
// pinned at enrolment, names this device, and is newer than the one held and
// no older than the floor: the highest sequence number this device has ever
// held, kept in identity.json (config.Identity.SettingsSeq) so that deleting
// the document from config.json does not lower it.
// Everything else on disk -- config.json itself -- is the local administrator's
// to edit, which is exactly why the protected fields are checked against the
// signed copy rather than read from it.
//
// Limits, stated once: a local administrator can rewrite identity.json and pin
// a key of their own, replace the binary, or remove it offline. This package
// makes tampering through the agent's own files and commands refused and
// visible; service hardening (internal/agent/service) makes stopping it
// deliberate on Windows. Neither is a defence against a determined
// administrator without a kernel component. See docs/TAMPER_PROTECTION.md.
package tamper

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// ErrCodeRequired means tamper protection is on and no code was given; ErrBadCode
// that the code given is not this device's.
var (
	ErrCodeRequired = errors.New("tamper protection is on: uninstalling needs this device's uninstall code")
	ErrBadCode      = errors.New("that is not this device's uninstall code")
	// ErrUnverifiable means the signed settings do not verify, are missing,
	// or are older than settings this device has already held, so no code
	// can be checked. The running agent, which holds them in memory, can
	// still check one; see service.RequestRelease. A running agent that is
	// itself waiting for the control plane to send its settings again
	// refuses with this too.
	ErrUnverifiable = errors.New("the agent's signed settings are missing, out of date or do not verify, " +
		"so no uninstall code can be checked")
)

// Options assemble a Guard.
type Options struct {
	Identity config.Identity
	Log      *slog.Logger
	// Harden applies or lifts service hardening; Hardened reads it back. Nil
	// means this agent cannot be hardened (a per-user install, Linux, macOS).
	Harden   func(on bool) error
	Hardened func() (bool, error)
	// SaveFloor persists a verified document's sequence number and pinned
	// fields as Identity.SettingsSeq and Identity.SettingsPin, in one write.
	// Nil rewrites identity.json in the data directory directly; the agent
	// passes one that goes through its own identity, so a certificate
	// renewal cannot write an older floor back.
	SaveFloor func(seq int64, pin config.SettingsPin) error
}

// Guard is the agent's tamper protection while it runs.
type Guard struct {
	dataDir  string
	deviceID string
	pinned   ed25519.PublicKey
	log      *slog.Logger
	harden   func(bool) error
	hardened func() (bool, error)
	save     func(int64, config.SettingsPin) error

	mu sync.Mutex
	// floor is the highest settings sequence number this device has held,
	// as persisted in identity.json. A document below it is a replay. While
	// the document held is below it -- the one in config.json was deleted,
	// or replaced with an older one -- the guard is behind: it checks no
	// uninstall code and lifts no hardening until the control plane sends
	// the current document, which it does because the agent reports the
	// older sequence number it holds.
	floor int64
	// pin is the pinned part of the document at the floor, as persisted
	// beside it; nil on an identity written before it existed. While the
	// guard is behind, config.json is held to it (see HoldPin).
	pin      *config.SettingsPin
	signed   *protocol.SignedAgentSettings
	settings *protocol.AgentSettings
	// effective is the configuration the agent runs with, after the pinned
	// fields were enforced; a document applied since start-up sets its
	// pinned fields here, and the process takes them at its next start.
	effective config.Config
	// applied is set once hardening has been put on successfully; after that a
	// descriptor found without it was changed by someone else.
	applied bool
	// released is set once a valid code has lifted the hardening for an
	// uninstall; the guard then stops putting it back.
	released bool

	detected bool
	kind     string
	reason   string
	// events counts detections, so clearing after a heartbeat cannot swallow
	// one that happened while the beat was in flight.
	events int64
}

// Open verifies the signed settings config.json carries and enforces the
// pinned fields on cfg, returning the guard and the configuration to run with.
//
// A pinned field that differs is refused -- the signed value is used -- and
// reported, and config.json is put back. Signed settings that do not verify,
// that are older than the floor, or that are missing while the floor says
// the device held some, are ignored and reported; the control plane sends
// the current ones on the next heartbeat, because the agent then reports
// holding none.
//
// While the guard is behind, the pinned fields are held to the last verified
// document's instead (HoldPin), so a weaker mode or another server_url
// written beside the deleted document is refused and reported too.
//
// A floor of zero is an identity written before the floor existed, or by a
// fresh enrolment: the document in config.json then seeds it, and the first
// heartbeat raises it to the control plane's current one.
func Open(cfg config.Config, opt Options) (*Guard, config.Config) {
	g := &Guard{
		dataDir:  cfg.DataDir,
		deviceID: opt.Identity.DeviceID,
		pinned:   ed25519.PublicKey(opt.Identity.BundleSigningKey),
		log:      opt.Log,
		harden:   opt.Harden,
		hardened: opt.Hardened,
		save:     opt.SaveFloor,
		floor:    opt.Identity.SettingsSeq,
	}
	if p := opt.Identity.SettingsPin; p != nil {
		pin := *p
		g.pin = &pin
	}
	if g.log == nil {
		g.log = slog.Default()
	}
	if g.save == nil {
		g.save = func(seq int64, pin config.SettingsPin) error { return saveFloor(g.dataDir, seq, pin) }
	}

	// The data directory's config.json is where settings are kept, even when
	// `run -config` pointed somewhere else for everything else.
	signed := cfg.SignedSettings
	if disk, err := config.LoadFromDataDir(cfg.DataDir); err == nil {
		signed = disk.SignedSettings
	}
	if signed != nil {
		s, err := signed.Open(g.pinned, g.deviceID)
		switch {
		case err != nil:
			g.detect(protocol.TamperConfigChanged, "the signed settings in config.json do not verify and were ignored")
		case s.Seq < g.floor:
			g.detect(protocol.TamperConfigChanged, fmt.Sprintf("the signed settings in config.json (%d) are older "+
				"than settings this device already held (%d) and were ignored", s.Seq, g.floor))
		default:
			g.signed, g.settings = signed, &s
			if pin := pinOf(&s); s.Seq > g.floor || g.pin == nil || *g.pin != pin {
				// Already on disk, so already the state the agent runs in:
				// a floor that could not be written is raised in memory and
				// written again when the next document arrives.
				if err := g.save(s.Seq, pin); err != nil {
					g.log.Warn("could not record the signed settings floor", "err", err)
				}
				g.floor, g.pin = s.Seq, &pin
			}
		}
	} else if g.floor > 0 {
		g.detect(protocol.TamperConfigChanged, fmt.Sprintf("the signed settings were removed from config.json "+
			"(this device already held settings %d)", g.floor))
	}
	cfg.SignedSettings = g.signed

	var changed []string
	if g.behind() {
		cfg, changed = HoldPin(cfg, g.pin)
	} else {
		cfg, changed = Enforce(cfg, g.settings)
	}
	if len(changed) > 0 {
		g.detect(protocol.TamperConfigChanged, "unsigned change to "+strings.Join(changed, ", ")+" refused")
		g.heal(cfg)
	}
	g.effective = cfg
	return g, cfg
}

// Enforce puts the pinned fields of a protected settings document back onto
// cfg, and names the ones it had to change. With protection off, or no
// document, cfg is returned as it is.
func Enforce(cfg config.Config, s *protocol.AgentSettings) (config.Config, []string) {
	if s == nil || !s.TamperProtection {
		return cfg, nil
	}
	var changed []string
	if p := s.Pinned.ServerURL; p != "" && cfg.ServerURL != p {
		cfg.ServerURL = p
		changed = append(changed, "server_url")
	}
	if p := config.Mode(s.Pinned.Mode); p != "" && cfg.Mode != p {
		cfg.Mode = p
		changed = append(changed, "mode")
	}
	return cfg, changed
}

// HoldPin is Enforce for a guard that is behind, against the pinned part of
// the last verified document: the server_url it pinned is used whatever
// config.json now says, so the agent keeps reaching the control plane that
// will send the current document back; and the mode is at least as strict as
// the one it pinned -- a stricter local mode stands, a weaker one is refused.
// With protection off in that document, or none recorded (an identity
// written before the pin was), cfg is returned as it is: those fields were
// the local administrator's to change.
//
// Whether protection is on is read from the pin alone, as Enforce reads it
// from the verified document alone: config.json has no switch of its own,
// and the only way to say "off" there -- an older signed document -- is
// below the floor and refused. Turning protection off takes a verified
// document.
func HoldPin(cfg config.Config, p *config.SettingsPin) (config.Config, []string) {
	if p == nil || !p.TamperProtection {
		return cfg, nil
	}
	var changed []string
	if p.ServerURL != "" && cfg.ServerURL != p.ServerURL {
		cfg.ServerURL = p.ServerURL
		changed = append(changed, "server_url")
	}
	if p.Mode != "" && !cfg.Mode.AtLeast(p.Mode) {
		cfg.Mode = p.Mode
		changed = append(changed, "mode")
	}
	return cfg, changed
}

// pinOf is the part of a verified document HoldPin needs.
func pinOf(s *protocol.AgentSettings) config.SettingsPin {
	return config.SettingsPin{TamperProtection: s.TamperProtection,
		ServerURL: s.Pinned.ServerURL, Mode: config.Mode(s.Pinned.Mode)}
}

// heal writes the enforced values and the signed document back to
// config.json, keeping everything else -- the proxy included -- as it is on
// disk. Only an existing file is rewritten: an agent run from -config with no
// enrolled config.json has nothing there to heal.
func (g *Guard) heal(effective config.Config) {
	disk, err := config.LoadFromDataDir(g.dataDir)
	if err != nil {
		return
	}
	disk.ServerURL, disk.Mode, disk.SignedSettings = effective.ServerURL, effective.Mode, g.signed
	if err := config.Save(g.dataDir, disk); err != nil {
		g.log.Warn("could not restore config.json", "err", err)
	}
}

// maxReason bounds the joined reasons a heartbeat carries: the control plane
// stores at most 500 characters of a reason or a report's detail.
const maxReason = 500

// detect records a detection. Reasons found before the last one was
// reported are kept, joined, so that two refusals at one start -- an older
// document that turned protection off, and a weaker mode beside it -- both
// reach the console rather than the second hiding the first.
func (g *Guard) detect(kind, reason string) {
	switch {
	case !g.detected || g.reason == "":
		g.reason = reason
	case !strings.Contains(g.reason, reason) && len(g.reason)+2+len(reason) <= maxReason:
		g.reason += "; " + reason
	}
	g.detected, g.kind = true, kind
	g.events++
	if g.log != nil {
		g.log.Warn("tamper detected", "kind", kind, "reason", reason)
	}
}

// Detect records a detection made outside the guard.
func (g *Guard) Detect(kind, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.detect(kind, reason)
}

// Settings returns the verified settings held, or nil.
func (g *Guard) Settings() *protocol.AgentSettings {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.settings == nil {
		return nil
	}
	s := *g.settings
	return &s
}

// behind reports whether the document held is older than the floor, or
// missing while the floor says the device held one. Called with g.mu held.
func (g *Guard) behind() bool {
	held := int64(0)
	if g.settings != nil {
		held = g.settings.Seq
	}
	return held < g.floor
}

// Floor is the highest settings sequence number this device has held.
func (g *Guard) Floor() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.floor
}

// Protected reports whether tamper protection is on for this device.
func (g *Guard) Protected() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.settings != nil && g.settings.TamperProtection
}

// State is what the heartbeat reports about the settings held. The sequence
// number is the document's, not the floor: a guard that is behind reports the
// older one, so the control plane sends the current document back.
func (g *Guard) State() protocol.SettingsState {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := protocol.SettingsState{Pinned: protocol.PinnedSettings{
		ServerURL: g.effective.ServerURL, Mode: string(g.effective.Mode),
	}}
	if g.settings != nil {
		st.Seq = g.settings.Seq
		if g.settings.Uninstall != nil {
			st.Generation = g.settings.Uninstall.Generation
		}
	}
	return st
}

// Health fills the tamper fields of a heartbeat and returns the detection
// count to pass to Acknowledge once the heartbeat has been answered.
func (g *Guard) Health(h *protocol.Health) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	h.TamperDetected, h.TamperKind, h.TamperReason = g.detected, g.kind, g.reason
	h.TamperProtected = g.settings != nil && g.settings.TamperProtection && g.applied && !g.released
	return g.events
}

// Acknowledge clears the detection once a heartbeat carrying it has been
// answered, unless something new was detected meanwhile.
func (g *Guard) Acknowledge(events int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.events == events {
		g.detected, g.kind, g.reason = false, "", ""
	}
}

// Apply installs a settings document the control plane sent: verified,
// newer than the one held and no older than the floor, the floor raised to
// it, written to config.json, then used. Hardening follows the document's
// tamper-protection switch.
//
// A guard that is behind takes a document at the floor: that is the control
// plane sending back the one whose copy in config.json was deleted.
func (g *Guard) Apply(signed protocol.SignedAgentSettings) error {
	s, err := signed.Open(g.pinned, g.deviceID)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.settings != nil && s.Seq <= g.settings.Seq {
		return fmt.Errorf("tamper: settings %d are not newer than %d", s.Seq, g.settings.Seq)
	}
	if s.Seq < g.floor {
		return fmt.Errorf("tamper: settings %d are older than settings %d this device already held", s.Seq, g.floor)
	}
	// The floor and its pin first: once anything has acted on this
	// document, an older one must be refused, and its pinned fields held,
	// even if config.json is then deleted. A failure here applies nothing,
	// and the control plane sends it again.
	if pin := pinOf(&s); s.Seq > g.floor || g.pin == nil || *g.pin != pin {
		if err := g.save(s.Seq, pin); err != nil {
			return fmt.Errorf("tamper: record the settings floor: %w", err)
		}
		g.floor, g.pin = s.Seq, &pin
	}
	// Written before it is used, like a renewed certificate: an agent that
	// restarts must come back holding what it last acted on. The document
	// wins over whatever was held before it, so its pinned fields go into
	// config.json with it, and the running process starts with them next
	// time.
	disk, err := config.LoadFromDataDir(g.dataDir)
	if errors.Is(err, os.ErrNotExist) {
		disk = g.effective
	} else if err != nil {
		return fmt.Errorf("tamper: read config.json: %w", err)
	}
	disk, _ = Enforce(disk, &s)
	disk.SignedSettings = &signed
	if err := config.Save(g.dataDir, disk); err != nil {
		return fmt.Errorf("tamper: write config.json: %w", err)
	}
	g.signed, g.settings = &signed, &s
	g.effective, _ = Enforce(g.effective, &s)
	g.effective.SignedSettings = &signed
	g.log.Info("applied signed agent settings", "seq", s.Seq,
		"tamper_protection", s.TamperProtection, "code_generation", generation(&s))
	g.syncHardening()
	return nil
}

// Check is the periodic integrity check, run before each heartbeat: the
// config.json on disk against the signed copy, and the service hardening
// against what tamper protection says. Anything found is put back and
// reported.
func (g *Guard) Check() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.settings != nil && g.settings.TamperProtection {
		disk, err := config.LoadFromDataDir(g.dataDir)
		if err == nil {
			var why []string
			if disk.SignedSettings == nil || string(disk.SignedSettings.Payload) != string(g.signed.Payload) ||
				string(disk.SignedSettings.Signature) != string(g.signed.Signature) {
				why = append(why, "signed_settings")
			}
			_, changed := Enforce(disk, g.settings)
			why = append(why, changed...)
			if len(why) > 0 {
				g.detect(protocol.TamperConfigChanged, "unsigned change to "+strings.Join(why, ", ")+" refused")
				g.heal(g.effective)
			}
		}
	} else if g.behind() {
		if disk, err := config.LoadFromDataDir(g.dataDir); err == nil {
			if _, changed := HoldPin(disk, g.pin); len(changed) > 0 {
				g.detect(protocol.TamperConfigChanged, "unsigned change to "+strings.Join(changed, ", ")+" refused")
				g.heal(g.effective)
			}
		}
	}
	g.syncHardening()
}

// syncHardening makes the service's hardening match the settings. Called with
// g.mu held.
func (g *Guard) syncHardening() {
	if g.harden == nil || g.released {
		return
	}
	want := g.settings != nil && g.settings.TamperProtection
	if !want && g.behind() {
		// Not knowing the current settings is no reason to lift anything:
		// the hardening stays as it is until they arrive.
		return
	}
	if !want {
		if g.applied {
			if err := g.harden(false); err != nil {
				g.log.Warn("could not lift service hardening", "err", err)
				return
			}
			g.applied = false
		}
		return
	}
	if g.applied && g.hardened != nil {
		if on, err := g.hardened(); err == nil && on {
			return
		} else if err == nil {
			g.detect(protocol.TamperServiceChanged, "the service's protection was removed and has been put back")
		}
	}
	if err := g.harden(true); err != nil {
		g.log.Warn("could not harden the agent service", "err", err)
		return
	}
	g.applied = true
}

// CheckCode reports whether code is this device's current uninstall code.
// ErrCodeRequired when none is given, nil when protection is off, and
// ErrUnverifiable while the guard is behind its floor.
func (g *Guard) CheckCode(code string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.behind() {
		return ErrUnverifiable
	}
	return checkCode(g.settings, g.deviceID, code)
}

// Release lifts the hardening for an uninstall, after a valid code. The guard
// stops putting it back until the process exits.
func (g *Guard) Release(code string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.behind() {
		return ErrUnverifiable
	}
	if err := checkCode(g.settings, g.deviceID, code); err != nil {
		return err
	}
	g.released = true
	if g.harden == nil || !g.applied {
		return nil
	}
	if err := g.harden(false); err != nil {
		return err
	}
	g.applied = false
	return nil
}

func checkCode(s *protocol.AgentSettings, deviceID, code string) error {
	if s == nil || !s.TamperProtection {
		return nil
	}
	if strings.TrimSpace(code) == "" {
		return ErrCodeRequired
	}
	if s.Uninstall == nil || !s.Uninstall.Check(deviceID, code) {
		return ErrBadCode
	}
	return nil
}

func generation(s *protocol.AgentSettings) int {
	if s == nil || s.Uninstall == nil {
		return 0
	}
	return s.Uninstall.Generation
}

// Uninstall is what the uninstall command decides, from disk alone, before it
// touches the service.
type Uninstall struct {
	// Protected is whether tamper protection is on in the settings on disk.
	Protected bool
	// Generation is the code generation checked against.
	Generation int
	Identity   config.Identity
	Config     config.Config
	// Enrolled is false when there is no identity: never protected.
	Enrolled bool
}

// CheckUninstall reads the agent's state in dataDir and checks code against
// it. A device that never enrolled, or whose settings never turned
// protection on, needs no code: that is the documented escape for a machine
// that was never protected. A device whose settings no longer verify, are
// older than its floor, or are gone while the floor says it held some cannot
// check a code here (ErrUnverifiable); on Windows the running agent can.
func CheckUninstall(dataDir, code string) (Uninstall, error) {
	var u Uninstall
	id, err := config.LoadIdentity(dataDir)
	if err != nil {
		return u, nil
	}
	u.Identity, u.Enrolled = id, true
	cfg, err := config.LoadFromDataDir(dataDir)
	if err != nil || cfg.SignedSettings == nil {
		if id.SettingsSeq > 0 {
			return u, ErrUnverifiable
		}
		return u, nil
	}
	u.Config = cfg
	s, err := cfg.SignedSettings.Open(ed25519.PublicKey(id.BundleSigningKey), id.DeviceID)
	if err != nil || s.Seq < id.SettingsSeq {
		return u, ErrUnverifiable
	}
	u.Protected, u.Generation = s.TamperProtection, generation(&s)
	return u, checkCode(&s, id.DeviceID, code)
}

// saveFloor writes seq and pin into dataDir's identity.json as SettingsSeq
// and SettingsPin, in one write. A seq below the one recorded changes
// nothing: the floor is never lowered.
func saveFloor(dataDir string, seq int64, pin config.SettingsPin) error {
	id, err := config.LoadIdentity(dataDir)
	if err != nil {
		return err
	}
	if next, ok := config.WithSettingsFloor(id, seq, pin); ok {
		return config.SaveIdentity(dataDir, next)
	}
	return nil
}
