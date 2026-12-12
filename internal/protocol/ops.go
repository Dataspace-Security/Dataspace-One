package protocol

import (
	"crypto/ed25519"
	"crypto/sha1" // #nosec G505 -- RFC 4122 version 5 UUIDs are defined on SHA-1; an identifier
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// IT operations, consent first (Phase 8).
//
// Every capability here can hurt the person at the device, so each starts off
// for a tenant until an owner switches it on under Settings, Security controls,
// and every use is audited on the server. The device is told what is on in one
// small signed document, the ops document, that it fetches at OpsPath on a
// slow poll and receives inside the isolate and release commands for speed.
//
// The document is signed with the tenant key the agent pinned at enrolment,
// like the agent settings and the exceptions document, under its own context
// (OpsContext), so none of the three can be presented as another. It carries
// a device's isolation order: who can answer for the server must not be able
// to cut a laptop off, or let one back on, by sending JSON.
//
// Ordering: IssuedAt is the database clock at signing. An agent applies a
// document only if it is not older than the one it holds, so a captured
// "not isolated" document cannot be replayed after an isolation.

// OpsPath is where an agent fetches its ops document (GET).
const OpsPath = "/api/agent/v1/ops"

// OpsIsolationPath is where an agent reports what it did about an isolation
// order (POST IsolationReport): applied, failed, released offline, expired.
const OpsIsolationPath = "/api/agent/v1/ops/isolation"

// RetrievalUploadPath is where an agent uploads a retrieved file (PUT, raw
// bytes, at most the payload's MaxBytes). {id} is the retrieval id.
const RetrievalUploadPath = "/api/agent/v1/retrievals/{id}"

// RetrievalSHA256Header carries the hex SHA-256 of an uploaded file, which
// the server checks against the bytes it received.
const RetrievalSHA256Header = "X-Content-SHA256"

// FIMReportPath is where an agent posts its quiet FIM roll-up (POST FIMReport).
const FIMReportPath = "/api/agent/v1/fim"

// OpsContext prefixes the signed bytes. Versioned with the format.
const OpsContext = "dssone-ops-settings:v1\n"

// Command kinds for Phase 8. An isolate or release command's payload is a
// SignedOpsSettings: the agent applies it exactly as it would a polled one,
// so the command adds speed and nothing else -- no authority of its own.
const (
	CommandKindIsolate      = "isolate"
	CommandKindRelease      = "release_isolation"
	CommandKindRetrieveFile = "retrieve_file"
)

// Capability names, shared by the server's switches and the device's copy.
// Script execution is named after its permission, "script.run": the script
// library (internal/server/scripts.Capability) checks the switch by that name.
const (
	CapabilityDeviceIsolation = "device_isolation"
	CapabilityFileRetrieval   = "file_retrieval"
	CapabilityRemoteConnect   = "remote_connect"
	CapabilityScriptExecution = "script.run"
	CapabilityFIM             = "fim"
	CapabilityAppControl      = "app_control"
	// CapabilityNetworkScan (netscan.go) is declared beside the scan itself.
)

// MaxIsolation is the longest an isolation may run. The agent also holds an
// order to this from the moment it received it, whatever its clock says about
// the expiry, so a wrong clock cannot keep a device cut off for longer.
const MaxIsolation = 7 * 24 * time.Hour

// IsolationReleasePolicy is the "policy" an offline release code is minted
// for, in internal/exceptioncode's scheme: the code is bound to one isolation
// of one device and to nothing else, so it cannot unlock an exception, nor an
// exception code release a device.
func IsolationReleasePolicy(isolationID string) string {
	return "isolation-release:" + strings.ToLower(isolationID)
}

// OpsSettings is what the server says about one device's IT operations.
type OpsSettings struct {
	TenantID string    `json:"tenant_id"`
	DeviceID string    `json:"device_id"`
	IssuedAt time.Time `json:"issued_at"`
	// OrgName is the tenant's display name, for "isolated by <org> until
	// <time>" on the device.
	OrgName string `json:"org_name,omitempty"`
	// Capabilities are the tenant's switches. The device refuses a command
	// for a capability that is off here, whatever the command says: remote
	// sessions and scripts check RemoteConnect and ScriptExecution.
	Capabilities OpsCapabilities `json:"capabilities"`
	// Isolation is the order in force for this device; nil means none.
	Isolation *IsolationOrder `json:"isolation,omitempty"`
	FIM       FIMSettings     `json:"fim"`
	// CodeKey is this device's offline-code key (exceptioncode.DeviceKey),
	// the same key the exceptions document carries, so a device that has
	// never fetched that document can still check a release code.
	CodeKey []byte `json:"code_key,omitempty"`
	// AppControl is the applications to stop (or, in audit mode, only
	// record) when they start; nil while the capability is off.
	AppControl *AppControlSettings `json:"app_control,omitempty"`
	// Relay makes this device its site's patch relay (feature 35): it
	// listens on Port and serves package bytes to the site's other devices
	// over mutual TLS. Nil: not a relay, nothing listens.
	Relay *RelaySettings `json:"relay,omitempty"`
	// NetworkScan makes this device an active network scanner (PRD 33,
	// netscan.go): set only while the workspace switch is on AND an
	// administrator designated this device. Nil: nothing is scanned.
	NetworkScan *NetworkScanSettings `json:"network_scan,omitempty"`
	// WUfB is this Windows device's Windows Update for Business deferral
	// (osconfig.go); nil while the tenant has it off.
	WUfB *WUfBPolicy `json:"wufb,omitempty"`
	// Baseline is the configuration baseline rules this device checks and
	// the remediations an administrator approved (osconfig.go); nil when no
	// baseline applies.
	Baseline *BaselineSettings `json:"baseline,omitempty"`

	// Context is what the server knows about this device and its users for
	// the policy context conditions (PRD 3.2): site, users' risk bands,
	// compliance flags. Nil from a server that predates them; the agent then
	// treats every such fact as unknown.
	Context *DeviceContext `json:"context,omitempty"`
	// HostReport asks the device for its periodic host report (apphost.go):
	// local administrators and launches while app control is on, and
	// listening ports and connections on a device tagged server (for
	// dependency mapping). Nil: nothing is collected or sent.
	HostReport *HostReportSettings `json:"host_report,omitempty"`

	// Distribution is this device's distribution region (PRD P2, regional
	// distribution): the region's object storage endpoint and its relays
	// and gateways. A device whose site has no relay or mirror of its own
	// fetches from these before the central server. Nil when the workspace
	// has no regions. Every byte fetched is still checked against the
	// signed patch ticket, so these endpoints are a route, not an authority.
	Distribution *DistributionSettings `json:"distribution,omitempty"`
}

// DistributionSettings is one device's region and its endpoints.
type DistributionSettings struct {
	Region string `json:"region"`
	// ObjectStoreURL is an https base; objects are addressed as
	// <base>/<sha256>, as a site distribution point is.
	ObjectStoreURL string        `json:"object_store_url,omitempty"`
	Relays         []RegionRelay `json:"relays,omitempty"`
}

// RegionRelay is a patch relay (or gateway) at a site in the device's
// region. The agent checks its certificate names DeviceID, as for a site
// relay.
type RegionRelay struct {
	DeviceID string `json:"device_id"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Gateway  bool   `json:"gateway,omitempty"`
}

// RelaySettings is one device's relay assignment.
type RelaySettings struct {
	Port int `json:"port"`
	// Gateway: fetch from the server what the relay does not hold, for
	// devices that cannot reach the internet.
	Gateway bool `json:"gateway,omitempty"`
	// CacheMB bounds the bytes kept; the oldest objects go first.
	CacheMB int `json:"cache_mb"`
	// Peer: this is device-to-device sharing at the device's site (0429),
	// not a designated relay. The device serves what it has downloaded.
	Peer bool `json:"peer,omitempty"`
}

// App-control modes. Learning blocks nothing and records every program
// that runs, so an allow list can be built from what the fleet really uses
// before it is enforced; audit records what the list would stop.
const (
	AppControlAudit    = "audit"
	AppControlEnforce  = "enforce"
	AppControlLearning = "learning"
)

// App-control list kinds. A block list stops the listed applications and
// lets everything else run; an allow list lets only listed applications
// (and the operating system's own, see appcontrol.SystemTrusted) run.
const (
	AppListBlock = "block"
	AppListAllow = "allow"
)

// Rule actions.
const (
	AppRuleBlock = "block"
	AppRuleAllow = "allow"
)

// App-rule match kinds. The first three were the original list; the rest
// are publisher (signer) trust:
//
//	publisher   Windows Authenticode signer subject, macOS Developer ID
//	            authority, or a Linux package's vendor/maintainer; '*' wildcards
//	thumbprint  Windows signing certificate SHA-1 thumbprint (hex)
//	team_id     macOS code-signing team identifier
//	package     Linux: the owning package's name ('*' wildcards; "*" alone is
//	            any file an installed package owns)
const (
	AppMatchSHA256     = "sha256"
	AppMatchPath       = "path"
	AppMatchName       = "name"
	AppMatchPublisher  = "publisher"
	AppMatchThumbprint = "thumbprint"
	AppMatchTeamID     = "team_id"
	AppMatchPackage    = "package"
)

// Windows native policy choices (AppControlSettings.WindowsNative). The
// agent's own kernel shims are unsigned, so Windows enforcement is in user
// mode: an AppLocker or WDAC policy the operating system itself enforces,
// generated from the rules, and the launch monitor that terminates a
// disallowed program just after it starts for what neither can express.
const (
	WindowsNativeOff       = ""
	WindowsNativeAuto      = "auto"
	WindowsNativeAppLocker = "applocker"
	WindowsNativeWDAC      = "wdac"
)

// AppControlSettings is the tenant's app-control list as one device holds it.
type AppControlSettings struct {
	Mode  string    `json:"mode"` // audit | enforce | learning
	Rules []AppRule `json:"rules"`
	// List is block (the default, and what older servers mean) or allow.
	List string `json:"list,omitempty"`
	// WindowsNative asks a Windows device to generate and apply an
	// operating-system policy from the rules (WindowsNative* constants).
	// The policy runs in audit mode unless Mode is enforce.
	WindowsNative string `json:"windows_native,omitempty"`
}

// AppRule matches an executable by SHA-256 (lower-case hex), full path (a
// path.Match glob), file name (case-insensitive) or one of the publisher
// kinds above. Action is block (the default) or allow.
type AppRule struct {
	ID     string `json:"id"`
	Match  string `json:"match"`
	Value  string `json:"value"`
	Action string `json:"action,omitempty"`
}

// AppAuthorizationChannel is the exception-grant channel of a temporary
// authorization of a blocked application.
const AppAuthorizationChannel = "app_launch"

// appAuthNamespace is the UUID namespace of AppAuthorizationID.
var appAuthNamespace = [16]byte{0x6f, 0x1c, 0x2e, 0x47, 0x93, 0x0a, 0x4b, 0x5d, 0x8e, 0x21, 0x3c, 0x77, 0x14, 0x52, 0xa9, 0xd0}

// AppAuthorizationID is the exception-grant policy id that authorizes one
// executable, by content, for a while: a name-based (version 5) UUID of its
// SHA-256, so the server and the device derive the same id without a rule
// to hang it on (an allow-list block names no rule).
func AppAuthorizationID(sha256hex string) string {
	h := sha1.New() // #nosec G401 -- RFC 4122 version 5 UUIDs are defined on SHA-1; an identifier, not a security use
	h.Write(appAuthNamespace[:])
	h.Write([]byte("sha256:" + strings.ToLower(sha256hex)))
	var u [16]byte
	copy(u[:], h.Sum(nil))
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// HostReportPath is where an agent posts its host report (POST HostReport).
const HostReportPath = "/api/agent/v1/host-report"

// HostReportSettings says what the host report carries.
type HostReportSettings struct {
	// Admins: members of the local administrators group(s).
	Admins bool `json:"admins,omitempty"`
	// Launches: programs seen starting -- every one while learning, and
	// privileged and portable (Downloads, temp, removable media) launches
	// always.
	Launches bool `json:"launches,omitempty"`
	// Network: listening ports and established connections, for server
	// dependency mapping. Only set for a device tagged server.
	Network bool `json:"network,omitempty"`
	// IntervalMinutes is how often the report is sent.
	IntervalMinutes int `json:"interval_minutes,omitempty"`
}

// Host-report bounds, enforced on both ends.
const (
	HostReportMaxAdmins      = 200
	HostReportMaxLaunches    = 1000
	HostReportMaxListeners   = 500
	HostReportMaxConnections = 2000
	HostReportDefaultMinutes = 15
)

// Launch kinds in a host report.
const (
	LaunchLearned    = "learned"
	LaunchPrivileged = "privileged"
	LaunchPortable   = "portable"
)

// HostReport is one periodic report.
type HostReport struct {
	Admins []LocalAdmin `json:"admins,omitempty"`
	// AdminsKnown is false when the device could not read its groups, so
	// an empty list is not read as "everyone was removed".
	AdminsKnown  bool             `json:"admins_known,omitempty"`
	Launches     []LaunchObserved `json:"launches,omitempty"`
	Listeners    []Listener       `json:"listeners,omitempty"`
	Connections  []Connection     `json:"connections,omitempty"`
	NetworkKnown bool             `json:"network_known,omitempty"`
	// Enforcement describes how app control acts on this device.
	Enforcement *AppEnforcementStatus `json:"enforcement,omitempty"`
}

// LocalAdmin is one member of an administrators group.
type LocalAdmin struct {
	Account string `json:"account"`
	// Group is the group it was found in (Administrators, admin, sudo, wheel).
	Group string `json:"group"`
}

// LaunchObserved is the roll-up of one program's starts of one kind since
// the last report.
type LaunchObserved struct {
	Kind      string    `json:"kind"`
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256,omitempty"`
	Publisher string    `json:"publisher,omitempty"`
	TeamID    string    `json:"team_id,omitempty"`
	Package   string    `json:"package,omitempty"`
	User      string    `json:"user,omitempty"`
	Parent    string    `json:"parent,omitempty"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Listener is a listening TCP port.
type Listener struct {
	Port    int    `json:"port"`
	Address string `json:"address,omitempty"`
	Process string `json:"process,omitempty"`
}

// Connection is an established outbound TCP connection.
type Connection struct {
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	Process    string `json:"process,omitempty"`
}

// Enforcement methods, stated plainly in the console (Rule 10).
const (
	// EnforceExecGate blocks before the program runs (Linux fanotify).
	EnforceExecGate = "exec_gate"
	// EnforceTerminate lets the program start and kills it within about a
	// second: it may already have done something in that time.
	EnforceTerminate = "terminate_after_launch"
	// EnforceNone: nothing acts on the list on this device.
	EnforceNone = "none"
)

// AppEnforcementStatus is how app control acts on a device.
type AppEnforcementStatus struct {
	Method string `json:"method"`
	// Native is the Windows operating-system policy, when one is managed.
	Native *NativePolicyStatus `json:"native,omitempty"`
	Detail string              `json:"detail,omitempty"`
}

// NativePolicyStatus is the state of a generated AppLocker or WDAC policy.
type NativePolicyStatus struct {
	Kind string `json:"kind"` // applocker | wdac
	Mode string `json:"mode"` // audit | enforce
	// State: applied | pending_restart | conflict | unsupported | error | removed
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// NotExpressed are rules the native policy cannot carry; the launch
	// monitor enforces them after launch instead.
	NotExpressed []string `json:"not_expressed,omitempty"`
}

// OpsCapabilities mirrors the tenant's Security controls switches.
type OpsCapabilities struct {
	DeviceIsolation bool `json:"device_isolation"`
	FileRetrieval   bool `json:"file_retrieval"`
	RemoteConnect   bool `json:"remote_connect"`
	ScriptExecution bool `json:"script_run"`
	FIM             bool `json:"fim"`
	AppControl      bool `json:"app_control,omitempty"`
	NetworkScan     bool `json:"network_scan,omitempty"`
}

// IsolationOrder cuts a device off from everything but the control plane and
// the listed exceptions until ExpiresAt, on the device's own clock.
type IsolationOrder struct {
	ID        string    `json:"id"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Allow are the administrator's exceptions: the identity provider, the
	// update server, a DNS resolver. The control plane itself is always
	// allowed and need not be listed.
	Allow []IsolationAllow `json:"allow,omitempty"`
	// AllowDNS lets name lookups out to any resolver (UDP and TCP port 53).
	// Off, only listed resolvers answer, and hostnames in Allow are resolved
	// when the rules are written.
	AllowDNS bool `json:"allow_dns,omitempty"`
}

// IsolationAllow is one exception: an IP address, a CIDR block or a host
// name, and optionally one port (0 means every port).
type IsolationAllow struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	Note string `json:"note,omitempty"`
}

// FIMSettings switch quiet file-integrity monitoring on and name what to
// watch beyond the agent's built-in set for its OS.
type FIMSettings struct {
	Enabled    bool     `json:"enabled"`
	ExtraPaths []string `json:"extra_paths,omitempty"`
	// Watches are the administrator's watched paths with their options
	// (fleet.go); every one is in ExtraPaths too. Absent from older servers.
	Watches []FIMWatch `json:"watches,omitempty"`
}

// SignedOpsSettings is an ops document and its signature, exactly as signed.
type SignedOpsSettings struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// ErrOpsSignature means the document does not verify under the pinned key.
var ErrOpsSignature = errors.New("protocol: ops document signature does not verify")

// OpsSigningBytes is what an ops document signature covers.
func OpsSigningBytes(payload []byte) []byte {
	return append([]byte(OpsContext), payload...)
}

// SignOpsSettings encodes and signs a document with sign, the tenant signing
// key's Sign.
func SignOpsSettings(o OpsSettings, sign func([]byte) []byte) (SignedOpsSettings, error) {
	payload, err := json.Marshal(o)
	if err != nil {
		return SignedOpsSettings{}, fmt.Errorf("protocol: encode ops document: %w", err)
	}
	return SignedOpsSettings{Payload: payload, Signature: sign(OpsSigningBytes(payload))}, nil
}

// Open verifies the document under the pinned key and checks it names this
// device, then decodes it. Nothing in it may be used before this returns nil.
func (s SignedOpsSettings) Open(pinned ed25519.PublicKey, deviceID string) (OpsSettings, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 {
		return OpsSettings{}, ErrOpsSignature
	}
	if !ed25519.Verify(pinned, OpsSigningBytes(s.Payload), s.Signature) {
		return OpsSettings{}, ErrOpsSignature
	}
	var out OpsSettings
	if err := json.Unmarshal(s.Payload, &out); err != nil {
		return OpsSettings{}, fmt.Errorf("protocol: decode ops document: %w", err)
	}
	if out.DeviceID == "" || !strings.EqualFold(out.DeviceID, deviceID) {
		return OpsSettings{}, fmt.Errorf("protocol: ops document is for device %s, not this one", out.DeviceID)
	}
	return out, nil
}

// Isolation report states.
const (
	IsolationStateApplied  = "applied"
	IsolationStateFailed   = "failed"
	IsolationStateReleased = "released"
	IsolationStateExpired  = "expired"
)

// Isolation release methods, as the agent reports them.
const (
	IsolationReleaseCommand     = "console"
	IsolationReleaseOfflineCode = "offline_code"
	IsolationReleaseExpiry      = "expiry"
	IsolationReleaseUninstall   = "uninstall"
)

// IsolationReport is what an agent says about an isolation order.
type IsolationReport struct {
	IsolationID string    `json:"isolation_id"`
	State       string    `json:"state"`
	Method      string    `json:"method,omitempty"`
	At          time.Time `json:"at"`
	// Backend names the mechanism: "nftables", "iptables", "windows-firewall", "pf".
	Backend string `json:"backend,omitempty"`
	Error   string `json:"error,omitempty"`
	// ControlPathScope says which programs on the device the isolation
	// still lets reach the control plane and the proxy the agent rides to
	// it: one of the IsolationScope values. Sent with "applied"; empty from
	// an agent that predates it.
	ControlPathScope string `json:"control_path_scope,omitempty"`
}

// Who, on an isolated device, can still reach the control plane and the
// proxy the agent rides to it. Anything wider than IsolationScopeAgent is a
// path out the isolation leaves open, and the console says so.
const (
	// IsolationScopeAgent: the agent's own service only (Linux, by its
	// systemd cgroup; Windows, by WFP filters on the agent's executable).
	IsolationScopeAgent = "agent"
	// IsolationScopeRoot: any process running as root, the account the agent
	// runs as (macOS always; Linux when the agent is not in a systemd
	// service cgroup the firewall can match).
	IsolationScopeRoot = "root"
	// IsolationScopeAccount: any process running as the agent's account,
	// which is not root.
	IsolationScopeAccount = "account"
	// IsolationScopeAll: every program on the device (Windows when the WFP
	// filters could not be written, and agents before they existed: a
	// Windows Firewall rule cannot exempt one program from a block rule).
	IsolationScopeAll = "all"
)

// ValidIsolationScope reports whether s is one of the IsolationScope values.
func ValidIsolationScope(s string) bool {
	switch s {
	case IsolationScopeAgent, IsolationScopeRoot, IsolationScopeAccount, IsolationScopeAll:
		return true
	}
	return false
}

// IsolationCommandResult answers an isolate or release command.
type IsolationCommandResult struct {
	// IsolationID is the order now in force, empty when none.
	IsolationID string     `json:"isolation_id,omitempty"`
	Isolated    bool       `json:"isolated"`
	Until       *time.Time `json:"until,omitempty"`
	Backend     string     `json:"backend,omitempty"`
	// ControlPathScope is IsolationReport.ControlPathScope for the order in
	// force.
	ControlPathScope string `json:"control_path_scope,omitempty"`
}

// RetrieveFilePayload asks the agent for one file an incident's event named.
// The command carries only the retrieval id; the one path an agent may read
// arrives sealed in Grant, signed by the tenant key the agent pinned at
// enrolment. A captured or forged command is refused: without a grant that
// verifies under the pinned key, nothing is read.
type RetrieveFilePayload struct {
	RetrievalID string `json:"retrieval_id"`
	// Path is the file the grant names, repeated here so the agent can say
	// "the grant names X" in its refusal without carrying the grant. It is
	// not trusted: Grant.Allowed is what is read.
	Path string `json:"path"`
	// MaxBytes is the most the server will take; a bigger file is refused on
	// the device, not truncated.
	MaxBytes int64 `json:"max_bytes"`
	// NotifyUser tells the person at the device that a copy was taken, when
	// the tenant has switched that on.
	NotifyUser bool   `json:"notify_user,omitempty"`
	OrgName    string `json:"org_name,omitempty"`
	// Grant seals the one incident-evidence path this retrieval may read.
	Grant *SignedRetrievalGrant `json:"grant,omitempty"`
}

// RetrievalGrantContext prefixes the signed bytes of a retrieval grant.
const RetrievalGrantContext = "dssone-retrieval-grant:v1\n"

// RetrievalGrant is what the server says about one retrieval: the one file
// the agent may read for it, sealed under the tenant's bundle signing key
// like every other document the agent trusts. The path came from an
// incident event on this device, so the grant is a bounded allow-list --
// and the deny-list beside it makes sure that never reaches key material.
type RetrievalGrant struct {
	Purpose string `json:"purpose"`
	// Retrieval is the command's retrieval id; a grant is for one retrieval.
	Retrieval string `json:"retrieval"`
	DeviceID  string `json:"device_id"`
	// Allowed is the one path the agent may read for this retrieval.
	Allowed  []string  `json:"allowed"`
	IssuedAt time.Time `json:"issued_at"`
}

// SignedRetrievalGrant is a grant and its signature, exactly as signed.
type SignedRetrievalGrant struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// ErrRetrievalGrant means the retrieval grant does not verify.
var ErrRetrievalGrant = errors.New("protocol: retrieval grant signature does not verify")

// RetrievalGrantSigningBytes is what a grant signature covers.
func RetrievalGrantSigningBytes(payload []byte) []byte {
	return append([]byte(RetrievalGrantContext), payload...)
}

// SignRetrievalGrant encodes and signs a grant with sign, the tenant
// signing key's Sign.
func SignRetrievalGrant(g RetrievalGrant, sign func([]byte) []byte) (SignedRetrievalGrant, error) {
	g.Purpose = "retrieval-grant"
	payload, err := json.Marshal(g)
	if err != nil {
		return SignedRetrievalGrant{}, fmt.Errorf("protocol: encode retrieval grant: %w", err)
	}
	return SignedRetrievalGrant{Payload: payload, Signature: sign(RetrievalGrantSigningBytes(payload))}, nil
}

// Open verifies the grant under the pinned key and checks it names this
// device and retrieval, then decodes it. Nothing in it may be used before
// this returns nil.
func (s SignedRetrievalGrant) Open(pinned ed25519.PublicKey, deviceID, retrieval string) (RetrievalGrant, error) {
	if len(pinned) != ed25519.PublicKeySize || len(s.Payload) == 0 {
		return RetrievalGrant{}, ErrRetrievalGrant
	}
	if !ed25519.Verify(pinned, RetrievalGrantSigningBytes(s.Payload), s.Signature) {
		return RetrievalGrant{}, ErrRetrievalGrant
	}
	var out RetrievalGrant
	if err := json.Unmarshal(s.Payload, &out); err != nil {
		return RetrievalGrant{}, fmt.Errorf("protocol: decode retrieval grant: %w", err)
	}
	if out.Purpose != "retrieval-grant" {
		return RetrievalGrant{}, ErrRetrievalGrant
	}
	if !strings.EqualFold(out.DeviceID, deviceID) || out.Retrieval != retrieval {
		return RetrievalGrant{}, fmt.Errorf("protocol: retrieval grant is for retrieval %s on device %s, not this one", out.Retrieval, out.DeviceID)
	}
	return out, nil
}

// RetrieveFileResult answers a retrieve_file command once the upload is done.
type RetrieveFileResult struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// Notified says a notice was shown on the device's screen (not that
	// anyone read it).
	Notified bool `json:"notified,omitempty"`
	// NotifyReason says why no notice was shown: no_session, locked, failed,
	// timeout or no_notifier. Empty when one was shown or none was asked for.
	NotifyReason string `json:"notify_reason,omitempty"`
}

// FIM change kinds.
const (
	FIMChanged = "changed"
	FIMCreated = "created"
	FIMDeleted = "deleted"
)

// FIM suppression reasons.
const (
	FIMSuppressedPackageManager = "package_manager"
	FIMSuppressedAgentUpdate    = "agent_update"
)

// FIMReport is a device's roll-up of watched-file changes: one group per
// file, kind and day, never one row per change. Groups are cumulative for
// their day, so the server keeps the latest count rather than adding.
type FIMReport struct {
	Groups []FIMGroup `json:"groups"`
}

// FIMGroup is the changes of one kind to one path on one day (UTC).
type FIMGroup struct {
	Day  string `json:"day"` // YYYY-MM-DD, UTC
	Path string `json:"path"`
	Kind string `json:"kind"`
	// Category is which built-in watch set the path belongs to: hosts,
	// sudoers, cron, systemd, launchd, startup, tasks, ssh, pam, custom.
	Category string    `json:"category,omitempty"`
	Count    int       `json:"count"`
	FirstAt  time.Time `json:"first_at"`
	LastAt   time.Time `json:"last_at"`
	// SuppressedCount of Count were made by a package manager run or the
	// agent's own update, and Suppressed names the latest reason.
	SuppressedCount int    `json:"suppressed_count,omitempty"`
	Suppressed      string `json:"suppressed,omitempty"`

	// Change detail of the latest change in the group, from agents that know
	// FIMWatch (fleet.go); absent otherwise. SHA256Before/After are the
	// content hashes either side of it (empty for none: a created file has
	// no before, a deleted one no after, a file too big to hash neither),
	// ModeBefore/After its permissions in octal, Owner the account that owns
	// the file now. Matches are the sensitive-data counts of the changed
	// file, only for a path watched with ScanSensitive. A polling monitor
	// cannot know which process made a change, so none is reported.
	SHA256Before string         `json:"sha256_before,omitempty"`
	SHA256After  string         `json:"sha256_after,omitempty"`
	ModeBefore   string         `json:"mode_before,omitempty"`
	ModeAfter    string         `json:"mode_after,omitempty"`
	Owner        string         `json:"owner,omitempty"`
	Matches      []MatchSummary `json:"matches,omitempty"`
}
