// Package config holds the agent's configuration and its persisted identity.
package config

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Mode decides whether verdicts are applied or only recorded.
//
// Monitor is the default and stays the default through M1: the decision loop
// produces a verdict either way, so enforcement is later wired to a decision
// that already exists rather than retrofitted. See docs/adr/0002.
type Mode string

const (
	ModeMonitor Mode = "monitor"
	ModeEnforce Mode = "enforce"
)

// Config is the agent's runtime configuration.
type Config struct {
	// ServerURL is the agent listener on the control plane.
	ServerURL string `json:"server_url"`
	// DataDir holds identity, policy cache, and spool.
	DataDir string `json:"data_dir"`
	Mode    Mode   `json:"mode"`

	HeartbeatInterval time.Duration `json:"heartbeat_interval"`
	UploadInterval    time.Duration `json:"upload_interval"`
	UploadBatchSize   int           `json:"upload_batch_size"`
	SpoolMaxBytes     int64         `json:"spool_max_bytes"`

	// The full activity log (docs/design/ACTIVITY_LOG.md): every evaluated
	// observation, metadata only, kept on the device and uploaded to the
	// control plane's archive. ActivityLogDisabled turns both off.
	// ActivityRetentionDays (default 365) and ActivityMaxBytes (default 1 GiB)
	// bound the local copy; ActivityUploadInterval (default 5 minutes) paces
	// the upload.
	ActivityLogDisabled    bool          `json:"activity_log_disabled,omitempty"`
	ActivityRetentionDays  int           `json:"activity_retention_days,omitempty"`
	ActivityMaxBytes       int64         `json:"activity_max_bytes,omitempty"`
	ActivityUploadInterval time.Duration `json:"activity_upload_interval,omitempty"`

	// WatchPaths are the directories the file collector observes. Empty means
	// the collector picks per-platform defaults (user profile directories).
	WatchPaths []string `json:"watch_paths"`

	// ScanPaths are the roots the discovery scanner walks. Empty means the
	// platform default, which is the user profile tree rather than the whole
	// disk: scanning Windows and Program Files costs the night and finds
	// nothing.
	ScanPaths []string `json:"scan_paths"`
	// ScanInterval is how often a full scan starts. Zero means the default.
	ScanInterval time.Duration `json:"scan_interval"`
	// ScanDisabled turns discovery off. A tenant running the agent purely for
	// enforcement, or one still measuring the endpoint impact, should be able
	// to say no to a background disk walk.
	ScanDisabled bool `json:"scan_disabled"`

	// SoftwareInventoryInterval is how often the agent reports installed
	// software. Zero means software.DefaultInterval.
	SoftwareInventoryInterval time.Duration `json:"software_inventory_interval"`
	// SoftwareInventoryDisabled turns the software-inventory report off, the
	// same opt-out ScanDisabled gives a tenant for the disk-at-rest scan.
	SoftwareInventoryDisabled bool `json:"software_inventory_disabled"`

	// FIMPaths are the security-critical files the agent tripwires: a system
	// binary, a hosts file, a driver. Empty means nothing is watched -- unlike
	// WatchPaths and ScanPaths, there is no platform default here, because a
	// wrong guess at what counts as security-critical on a machine this team
	// does not operate is worse than watching nothing until a tenant says.
	FIMPaths []string `json:"fim_paths,omitempty"`
	// FIMInterval is how often watched paths are re-checked. Zero means
	// collectors.DefaultFIMInterval.
	FIMInterval time.Duration `json:"fim_interval"`

	// BrowserDisabled turns the web channel off, closing the endpoint the
	// browser extension connects to.
	//
	// Present because that endpoint is reachable by the logged-in user by
	// necessity (ADR-0005), and a customer who has decided not to deploy the
	// extension should be able to close it rather than leave a door open onto a
	// feature they do not use.
	BrowserDisabled bool `json:"browser_disabled"`

	// AssistantHosts overrides the built-in list of AI assistants the extension
	// watches. Empty means the default set.
	//
	// Here so that a bank rolling out its own internal LLM sees prompts to it on
	// the next browser start, rather than waiting on an extension release going
	// through a store review.
	AssistantHosts []string `json:"assistant_hosts,omitempty"`

	// AIProxyListen is the address of the local explicit proxy that judges
	// direct calls to named AI APIs (api.openai.com, api.anthropic.com).
	// Empty means the proxy is not started. A program has to be pointed at
	// it; other hosts are tunneled and not decrypted.
	AIProxyListen string `json:"ai_proxy_listen,omitempty"`

	// MaxInspectBytes caps content inspection. Beyond it a file is recorded
	// with metadata only and flagged for asynchronous review, because blocking
	// user I/O to hash a 4 GB disk image is worse than not knowing.
	MaxInspectBytes int64 `json:"max_inspect_bytes"`

	// InsecureSkipVerify disables verification of the control plane's server
	// certificate. Development only, and enforced as such: see
	// cmd/dssone-agent.refuseInsecureRelease.
	//
	// What it does and does not expose, because "insecure" on its own invites
	// both panic and complacency.
	//
	// Policy is safe. A bundle is verified against the Ed25519 key pinned at
	// enrollment, so an on-path attacker cannot install a rule, and cannot roll
	// one back either.
	//
	// Two things are not. Events go to whoever answers, which is metadata about
	// every sensitive file on the endpoint plus any redacted evidence the policy
	// asked for. And the heartbeat response carries the enforcement kill switch,
	// so whoever answers it can turn this endpoint's enforcement off and the
	// console will go on showing it as enforcing.
	//
	// It is persisted at enrollment so that `run` needs no arguments, which is
	// what makes it dangerous: set once during a hurried pilot, it survives
	// every restart and nothing ever says so again. The agent therefore logs it
	// at every start and reports it on every heartbeat.
	InsecureSkipVerify bool `json:"insecure_skip_verify"`

	// UserMode is set when the agent was installed for one user without
	// administrator rights (`dssone-agent install -user`): it runs as that user,
	// only while they are signed in, and they can stop it. Reported on every
	// heartbeat so the console can say so, rather than showing the device as
	// protected the way a system service protects it.
	UserMode bool `json:"user_mode,omitempty"`

	// ScriptsDisabled and RemoteSessionsDisabled are local hard stops for a
	// patch-only air-gapped machine. They win over the signed ops document:
	// the control plane cannot turn scripts or remote sessions back on.
	// Set them in config.json. They are not a server setting.
	ScriptsDisabled        bool `json:"scripts_disabled,omitempty"`
	RemoteSessionsDisabled bool `json:"remote_sessions_disabled,omitempty"`

	// Proxy is the explicit HTTP(S) proxy for every connection to the
	// control plane, as "host:port" or a URL; "none" connects directly.
	// Empty means the standard environment (HTTPS_PROXY, NO_PROXY) and then
	// the system setting (WinHTTP on Windows) decide. See client.ProxyFunc.
	Proxy string `json:"proxy,omitempty"`

	// SignedSettings is the control plane's signed settings document for this
	// device (protocol.AgentSettings), exactly as received. It is what makes
	// the fields above tamper-evident: while it says tamper protection is on,
	// a server_url or mode on disk that differs from the signed one is
	// refused and reported. Written only by the agent; see
	// internal/agent/tamper.
	SignedSettings *protocol.SignedAgentSettings `json:"signed_settings,omitempty"`
	// Instance is set on a VDI desktop or a cloud instance (PRD 32): written
	// at enrolment, read for the machine id (a pool desktop is its pool and
	// slot) and for how a non-persistent desktop handles its queue.
	Instance *protocol.Instance `json:"instance,omitempty"`
}

// DefaultHeartbeatInterval is how often an agent checks in unless the control
// plane asks otherwise. Five minutes, the PRD's Part L figure, jittered by
// +/-20% on every beat: about 330 check-ins a second at 100,000 endpoints, and
// a device that misses three of them (presence.go) is reported within about
// twenty minutes. Must match agentapi.HeartbeatInterval and
// coverage.defaultHeartbeat.
const DefaultHeartbeatInterval = 5 * time.Minute

func Default() Config {
	return Config{
		Mode:              ModeMonitor,
		HeartbeatInterval: DefaultHeartbeatInterval,
		UploadInterval:    30 * time.Second,
		UploadBatchSize:   100,
		SpoolMaxBytes:     500 << 20,
		MaxInspectBytes:   8 << 20,
	}
}

func (c Config) Validate() error {
	if c.ServerURL == "" {
		return errors.New("config: server_url is required")
	}
	if c.DataDir == "" {
		return errors.New("config: data_dir is required")
	}
	if c.Mode != ModeMonitor && c.Mode != ModeEnforce {
		return fmt.Errorf("config: unknown mode %q", c.Mode)
	}
	return nil
}

func Load(path string) (Config, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: read: %w", err)
	}
	cfg := Default()
	if err := json.Unmarshal(body, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: parse: %w", err)
	}
	return cfg, cfg.Validate()
}

// configFile is the settings enrollment writes beside the identity, so that
// every later start finds them without being told again.
const configFile = "config.json"

// ConfigPath is where an enrolled agent keeps its settings.
func ConfigPath(dataDir string) string { return filepath.Join(dataDir, configFile) }

// Save writes the agent's configuration into its data directory.
//
// Enrollment calls this, which is the point: the agent is told the control
// plane's address exactly once, when somebody runs the installer, and it has to
// still know it after a reboot with no arguments. Until this existed the address
// was a flag on `enroll` and then thrown away -- `run` demanded it again, so a
// service definition had to carry a second copy of the URL and the two could
// disagree with nothing to notice.
//
// Written atomically, and with the same reasoning as SaveIdentity: a
// half-written config after a power loss is an endpoint that will not start.
//
// Note what is deliberately not written here. The token is not configuration --
// it is spent during enrollment and must not survive on disk, where it would be
// a credential for adding *more* devices to the tenant sitting on the machine
// most likely to be stolen.
func Save(dataDir string, c Config) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("config: create data dir: %w", err)
	}

	body, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}

	final := ConfigPath(dataDir)
	temp := final + ".tmp"
	if err := os.WriteFile(temp, body, 0o600); err != nil {
		return fmt.Errorf("config: write: %w", err)
	}
	if err := os.Rename(temp, final); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("config: commit: %w", err)
	}
	return nil
}

// LoadFromDataDir reads the configuration enrollment wrote, if there is one.
//
// Returns os.ErrNotExist when the agent has never enrolled, which the caller
// reports as "not enrolled" rather than as a missing file: those are the same
// state and only one of them is a sentence an administrator can act on.
func LoadFromDataDir(dataDir string) (Config, error) {
	return Load(ConfigPath(dataDir))
}

// Identity is what enrollment produced: the device's credential and the keys it
// pinned. Persisted under DataDir and readable only by the service account.
type Identity struct {
	DeviceID string `json:"device_id"`
	// CertificatePEM and KeyPEM are the mTLS client credential.
	CertificatePEM []byte `json:"certificate_pem"`
	KeyPEM         []byte `json:"key_pem"`
	// CAPEM is the tenant issuing CA, kept so the agent can verify its own
	// chain after a renewal.
	CAPEM []byte `json:"ca_pem"`
	// BundleSigningKey is the Ed25519 public key pinned at enrollment. Policy
	// that does not verify under it is not installed, whatever the transport
	// says.
	BundleSigningKey []byte `json:"bundle_signing_key"`
	// PatchSigningKeys are the Ed25519 public keys pinned at enrollment to
	// verify signed patch tickets. Deliberately separate from BundleSigningKey:
	// policy trust and patch trust are different keys. Like it, renewal never
	// changes them. Empty on a device enrolled before patch distribution, which
	// then refuses every patch install until its patch sync fetches the keys
	// in a bootstrap signed by BundleSigningKey (re-enrolling only when that
	// key is missing too).
	PatchSigningKeys [][]byte `json:"patch_signing_keys"`
	// PatchKeySeq is the last patch-key rotation applied to PatchSigningKeys.
	// Renewal preserves it; zero on a device enrolled before rotation existed
	// (it applies documents from seq 1).
	PatchKeySeq int64 `json:"patch_key_seq"`
	// SettingsSeq is the highest signed agent settings sequence number this
	// device has held: the floor below which a settings document is refused
	// (internal/agent/tamper). It lives here rather than beside the document
	// in config.json so that deleting the document does not lower it, and
	// removing this file un-enrols the device. Renewal and patch-key
	// rotation preserve it; zero on an identity written before the floor
	// existed or by a fresh enrolment, when the settings held seed it.
	SettingsSeq int64 `json:"settings_seq,omitempty"`
	// SettingsPin is what the signed settings document at SettingsSeq said
	// about the pinned fields, written in the same write as SettingsSeq. It
	// is what the agent holds config.json to while that document is missing
	// from config.json. Nil on an identity written before it existed, until
	// the next verified document.
	SettingsPin *SettingsPin `json:"settings_pin,omitempty"`
	EnrolledAt  time.Time    `json:"enrolled_at"`
	// MachineID is the machine id this identity was enrolled on. An agent
	// that starts on a machine with another id runs on a copy of another
	// device's identity (PRD 32).
	MachineID string `json:"machine_id"`
}

// SettingsPin is the pinned part of the last verified signed settings
// document: whether it turned tamper protection on, and the server_url and
// mode it pinned.
type SettingsPin struct {
	TamperProtection bool   `json:"tamper_protection"`
	ServerURL        string `json:"server_url"`
	Mode             Mode   `json:"mode"`
}

// WithSettingsFloor returns id with SettingsSeq and SettingsPin set to seq
// and pin, and whether that changed anything. A seq below the one recorded
// is refused (false): the floor is never lowered, and a pin is only ever
// written with the seq of the document it came from.
func WithSettingsFloor(id Identity, seq int64, pin SettingsPin) (Identity, bool) {
	if seq < id.SettingsSeq || (seq == id.SettingsSeq && id.SettingsPin != nil && *id.SettingsPin == pin) {
		return id, false
	}
	id.SettingsSeq, id.SettingsPin = seq, &pin
	return id, true
}

// AtLeast reports whether m is at least as strict as o: enforce blocks,
// monitor only records, so enforce is the stricter. An empty or unknown mode
// is weaker than both.
func (m Mode) AtLeast(o Mode) bool { return modeStrictness(m) >= modeStrictness(o) }

func modeStrictness(m Mode) int {
	switch m {
	case ModeEnforce:
		return 2
	case ModeMonitor:
		return 1
	}
	return 0
}

func (i Identity) Valid() bool {
	return i.DeviceID != "" && len(i.CertificatePEM) > 0 && len(i.KeyPEM) > 0
}

const identityFile = "identity.json"

func IdentityPath(dataDir string) string { return filepath.Join(dataDir, identityFile) }

func LoadIdentity(dataDir string) (Identity, error) {
	body, err := os.ReadFile(IdentityPath(dataDir))
	if err != nil {
		return Identity{}, err
	}
	var id Identity
	if err := json.Unmarshal(body, &id); err != nil {
		return Identity{}, fmt.Errorf("config: parse identity: %w", err)
	}
	if !id.Valid() {
		return Identity{}, errors.New("config: stored identity is incomplete")
	}
	return id, nil
}

// SaveIdentity writes the identity atomically.
//
// A half-written identity after a power loss during renewal would leave a
// device that cannot authenticate and cannot re-enrol without an operator
// visiting it.
func SaveIdentity(dataDir string, id Identity) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("config: create data dir: %w", err)
	}

	body, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return fmt.Errorf("config: encode identity: %w", err)
	}

	final := IdentityPath(dataDir)
	temp := final + ".tmp"
	if err := os.WriteFile(temp, body, 0o600); err != nil {
		return fmt.Errorf("config: write identity: %w", err)
	}
	if err := os.Rename(temp, final); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("config: commit identity: %w", err)
	}
	MarkEnrolled(dataDir)
	return nil
}

// EnrolledMarkerPath is the public "this machine is enrolled" marker beside a
// data directory: /var/lib/dssone.enrolled for the system agent. The data
// directory itself is root's alone (privdir), so the signed-in person's
// sign-in check cannot see the identity inside it; the marker says only that
// one exists. It holds nothing. Enrolment and package upgrades write it; they
// run as root outside the service's sandbox.
func EnrolledMarkerPath(dataDir string) string {
	return filepath.Clean(dataDir) + ".enrolled"
}

// runtimeEnrolledMarker is the same marker in the service's runtime directory
// (/run/dssone, world-readable), which the running agent can write under
// ProtectSystem=strict where /var/lib is read-only. Empty where there is none.
func runtimeEnrolledMarker() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return "/run/dssone/enrolled"
}

// enrolledMarkers lists where the markers for dataDir live; only the system
// data directory has them (a per-user directory is readable by its user).
func enrolledMarkers(dataDir string) []string {
	if filepath.Clean(dataDir) != filepath.Clean(SystemDataDir()) {
		return nil
	}
	out := []string{EnrolledMarkerPath(dataDir)}
	if p := runtimeEnrolledMarker(); p != "" {
		out = append(out, p)
	}
	return out
}

// MarkEnrolled writes the public markers for the system data directory, best
// effort: without one the sign-in check asks a connected machine to connect.
// Called on enrolment, by install on every upgrade, and at every start (into
// /run, which a reboot empties).
func MarkEnrolled(dataDir string) {
	writeMarkers(enrolledMarkers(dataDir))
}

// writeMarkers creates each marker, readable by everyone.
func writeMarkers(paths []string) {
	for _, p := range paths {
		// Chmod as well as create: install runs under the package scripts'
		// umask 077, which would leave the marker unreadable to the very
		// person it is for. A marker that is not a plain file is left alone.
		if fi, err := os.Lstat(p); err == nil {
			if fi.Mode().IsRegular() && fi.Mode().Perm() != 0o644 {
				_ = os.Chmod(p, 0o644) // #nosec G302 -- the enrolment marker is meant to be readable by everyone
			}
			continue
		}
		if f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644); err == nil { // #nosec G302 -- the enrolment marker is meant to be readable by everyone
			_ = f.Chmod(0o644)
			_ = f.Close()
		}
	}
}

// enrolledMarkerCandidates is where EnrolledIn looks when dir cannot be read:
// the system markers, or for any other directory the one beside it.
func enrolledMarkerCandidates(dir string) []string {
	if m := enrolledMarkers(dir); m != nil {
		return m
	}
	return []string{EnrolledMarkerPath(dir)}
}

// ClearEnrolled removes the public markers (uninstall with purge).
func ClearEnrolled(dataDir string) {
	for _, p := range enrolledMarkerCandidates(dataDir) {
		_ = os.Remove(p)
	}
}

// SpoolKey returns the agent's spool encryption key, creating it on first use.
//
// Stored beside the spool with owner-only permissions. On Windows the file is
// additionally protected by the service account's ACL; binding it to the
// machine through DPAPI is the next step and is what makes copying the spool
// directory to another machine useless.
func SpoolKey(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, "spool.key")

	key, err := os.ReadFile(path)
	if err == nil && len(key) == 32 {
		return key, nil
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("config: read spool key: %w", err)
	}

	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("config: generate spool key: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("config: write spool key: %w", err)
	}
	return key, nil
}

// DefaultDataDir is where the agent keeps its state when nothing says otherwise.
//
// Lives here rather than in a command, because more than one binary needs the
// same answer and they must not be able to disagree. (dssone-browser-host no
// longer derives its socket from this: a system agent's directory is one the
// signed-in user cannot enter. See browser.HostEndpoints.)
//
// The system location wins whenever it holds an enrolment; a per-user install's
// directory is used when only it does. So `status`, `run` and the browser host
// find either kind of agent with no flags. With neither enrolled, Windows
// defaults to the system location and macOS and Linux to the user's own, as
// they always have.
func DefaultDataDir() string {
	system := SystemDataDir()
	if EnrolledIn(system) {
		return system
	}
	user := UserDataDir()
	if runtime.GOOS == "windows" {
		if EnrolledIn(user) {
			return user
		}
		return system
	}
	if user != "" {
		return user
	}
	return system
}

// SystemDataDir is where a system service keeps its state: a fixed system
// location, the same whoever ran the installer.
//
// Not derived from HOME. On macOS `sudo` keeps the invoking user's HOME, so a
// location under it put the root daemon's state inside that user's Library --
// the very folder a per-user install uses, so the two collided and shared one
// identity.
//
// The folder is named DSSONE: C:\ProgramData\DSSONE, /Library/Application
// Support/DSSONE, /var/lib/dssone. Agents installed before the rename kept
// their state in the legacy location (LegacySystemDataDir); MigrateDataDirs
// moves it here when the agent starts, and nothing reads the legacy folder
// after that (migrate.go).
func SystemDataDir() string { return systemDataDir() }

func systemDataDir() string {
	switch runtime.GOOS {
	case "windows":
		if base := os.Getenv("ProgramData"); base != "" {
			return filepath.Join(base, "DSSONE")
		}
		return `C:\ProgramData\DSSONE`
	case "darwin":
		return "/Library/Application Support/DSSONE"
	default:
		return "/var/lib/dssone"
	}
}

// LegacySystemDataDir is where agents before the DSSONE folder kept their
// state. Only the migration reads it.
func LegacySystemDataDir() string {
	switch runtime.GOOS {
	case "windows":
		if base := os.Getenv("ProgramData"); base != "" {
			return filepath.Join(base, "Dataspace", "DLP")
		}
		return `C:\ProgramData\Dataspace\DLP`
	case "darwin":
		return "/Library/Application Support/Dataspace/DLP"
	default:
		return "/var/lib/dataspace-dlp"
	}
}

// CanonicalDataDir maps a legacy folder named explicitly (a service
// registered before the rename passes -data-dir with it) to the folder in
// use now.
func CanonicalDataDir(dir string) string {
	clean := filepath.Clean(dir)
	switch clean {
	case filepath.Clean(LegacySystemDataDir()):
		return SystemDataDir()
	case filepath.Clean(LegacyUserDataDir()):
		return UserDataDir()
	}
	return dir
}

// UserDataDir is where a per-user install keeps its state: inside the user's
// profile, which they can write without administrator rights. Empty when the
// profile cannot be found (HOME or LOCALAPPDATA unset): there is no safe
// fallback, because a shared directory such as /tmp is one another user can
// create first and so own the folder holding this device's private key.
func UserDataDir() string { return userDataDir() }

func userDataDir() string {
	if runtime.GOOS == "windows" {
		if base := os.Getenv("LOCALAPPDATA"); base != "" {
			return filepath.Join(base, "DSSONE")
		}
		return ""
	}
	if base, err := os.UserConfigDir(); err == nil && base != "" {
		if runtime.GOOS == "darwin" {
			return filepath.Join(base, "DSSONE")
		}
		return filepath.Join(base, "dssone")
	}
	return ""
}

// LegacyUserDataDir is where a per-user agent before the DSSONE folder kept
// its state. Only the migration reads it.
func LegacyUserDataDir() string {
	if runtime.GOOS == "windows" {
		if base := os.Getenv("LOCALAPPDATA"); base != "" {
			return filepath.Join(base, "Dataspace", "DLP")
		}
		return ""
	}
	if base, err := os.UserConfigDir(); err == nil && base != "" {
		return filepath.Join(base, "dataspace-dlp")
	}
	return ""
}

// EnrolledIn reports whether dir holds an enrolled identity.
func EnrolledIn(dir string) bool {
	if dir == "" {
		return false
	}
	_, err := os.Stat(IdentityPath(dir))
	if err == nil {
		return true
	}
	// Not root, looking at root's directory: the identity cannot be seen,
	// so read the public marker the agent keeps beside it.
	if errors.Is(err, os.ErrPermission) {
		for _, p := range enrolledMarkerCandidates(dir) {
			if _, merr := os.Stat(p); merr == nil {
				return true
			}
		}
	}
	return false
}

// UserModeIn reports whether the agent enrolled in dir was installed for one
// user (install -user).
func UserModeIn(dir string) bool {
	c, err := LoadFromDataDir(dir)
	return err == nil && c.UserMode
}
