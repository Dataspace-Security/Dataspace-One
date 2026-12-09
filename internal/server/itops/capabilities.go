// Package itops is the server half of Phase 8, IT operations with consent
// first: the per-tenant switches for every risky capability, device
// isolation, file retrieval from an incident, and quiet file-integrity
// monitoring.
//
// # Two gates, both required
//
// A capability does something to the person at a device -- cuts their
// network, copies a file off their disk, shows their screen, runs a script --
// so using one needs two separate things:
//
//  1. the capability switched on for the tenant (Security controls). It
//     starts off; only the owner switches it, with a fresh second factor and
//     a typed reason (api.requireStepUp), and the change is audited and
//     announced;
//  2. the RBAC permission for the act (rbac.Operations): device.isolate and
//     device.release are separate rights, as are remote.view and
//     remote.control. The owner holds them all by default; nobody else does
//     until the owner gives them through a custom role.
//
// The device is told which capabilities are on in its signed ops document
// (protocol.OpsSettings) and refuses a command for one that is off, so a
// forged or stale server answer cannot use a capability the owner never
// switched on.
//
// The remote-connect and script-execution features are built elsewhere; this
// package only gives them their switches and names. Their handlers call
// api.Server.requireCapability(w, r, rbac.RemoteControl,
// protocol.CapabilityRemoteConnect) and so on.
package itops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rbac"
)

// Info describes one capability for the console.
type Info struct {
	Name        string            `json:"name"`
	Label       string            `json:"label"`
	Description string            `json:"description"`
	Permissions []rbac.Permission `json:"permissions"`
}

// Catalogue is every capability, in the order Security controls lists them.
var Catalogue = []Info{
	{
		Name: protocol.CapabilityDeviceIsolation, Label: "Device isolation",
		Description: "Cut a device off the network until a set time, except for this management server " +
			"and the exceptions you list. The device lifts it on its own clock when the time is up, " +
			"and a helpdesk can release it with an offline code.",
		Permissions: []rbac.Permission{rbac.DeviceIsolate, rbac.DeviceRelease},
	},
	{
		Name: protocol.CapabilityFileRetrieval, Label: "File retrieval",
		Description: "From an open incident, ask the device for the original file an event names. " +
			"The copy is size-capped, sealed at rest, and deleted when it expires.",
		Permissions: []rbac.Permission{rbac.FileRetrieve},
	},
	{
		Name: protocol.CapabilityRemoteConnect, Label: "Remote connect",
		Description: "See or control a device's screen, move files and open a shell in a remote session.",
		Permissions: []rbac.Permission{rbac.RemoteView, rbac.RemoteControl, rbac.RemoteFiles, rbac.RemoteShell},
	},
	{
		Name: protocol.CapabilityScriptExecution, Label: "Script execution",
		Description: "Run scripts from the library on devices.",
		Permissions: []rbac.Permission{rbac.ScriptRun},
	},
	{
		Name: protocol.CapabilityFIM, Label: "File integrity monitoring",
		Description: "Watch hosts, sudoers, cron, service and startup files for change. " +
			"Changes are grouped per file per day, package updates are set aside, and you get a daily summary.",
		Permissions: []rbac.Permission{rbac.FIMView},
	},
	{
		Name: protocol.CapabilityAppControl, Label: "App control",
		Description: "Stop listed applications from starting, matched by file hash, path, name or publisher, " +
			"or allow only listed ones. Learn what runs first, then audit, then enforce. Linux stops a program before it runs; " +
			"Windows and macOS terminate it just after it starts (Windows can also apply an AppLocker or WDAC policy). " +
			"Also reports local administrators and programs run from Downloads, temporary folders or USB drives.",
		Permissions: []rbac.Permission{rbac.AppControlManage},
	},
	{
		Name: protocol.CapabilityNetworkScan, Label: "Network discovery scan",
		Description: "Let the devices you choose as scanners look for machines without the agent on the subnets " +
			"they are on: an echo request and a connection attempt to a few management ports (SSH, SMB, RDP, " +
			"WinRM, AFP) per address, rate-limited, private ranges only, never more than a /22 per run. " +
			"Your network's intrusion detection may notice it; tell the network team first.",
		Permissions: []rbac.Permission{rbac.NetworkScanManage},
	},
}

// NetworkScanOptions are the network scan switch's options.
type NetworkScanOptions struct {
	// IntervalHours is how often each scanner runs.
	IntervalHours int `json:"interval_hours"`
	// RatePerSecond is the most probes each scanner sends a second.
	RatePerSecond int `json:"rate_per_second"`
}

// NetworkScanOptionsOf decodes stored options, with defaults for anything
// unreadable or out of range.
func NetworkScanOptionsOf(raw []byte) NetworkScanOptions {
	var o NetworkScanOptions
	_ = json.Unmarshal(raw, &o)
	if o.IntervalHours < protocol.NetworkScanMinIntervalHours || o.IntervalHours > protocol.NetworkScanMaxIntervalHours {
		o.IntervalHours = protocol.NetworkScanDefaultIntervalHours
	}
	if o.RatePerSecond < 1 || o.RatePerSecond > protocol.NetworkScanMaxRate {
		o.RatePerSecond = protocol.NetworkScanDefaultRate
	}
	return o
}

// AppControlOptions are the app-control switch's options.
type AppControlOptions struct {
	// Mode is "audit" (record each start of a listed app) or "enforce"
	// (stop it). Audit is the default: a list is tried out before it blocks.
	Mode string `json:"mode,omitempty"`
	// List is block (stop what is listed) or allow (stop what is not).
	List string `json:"list,omitempty"`
	// WindowsNative: "" (off), auto, applocker or wdac -- generate and apply
	// an operating-system policy on Windows devices.
	WindowsNative string `json:"windows_native,omitempty"`
}

// AppControlOptionsOf decodes stored options; unreadable options read as
// audit, block list, no native policy.
func AppControlOptionsOf(raw []byte) AppControlOptions {
	var o AppControlOptions
	_ = json.Unmarshal(raw, &o)
	if o.Mode != protocol.AppControlEnforce && o.Mode != protocol.AppControlLearning {
		o.Mode = protocol.AppControlAudit
	}
	if o.List != protocol.AppListAllow {
		o.List = protocol.AppListBlock
	}
	switch o.WindowsNative {
	case protocol.WindowsNativeAuto, protocol.WindowsNativeAppLocker, protocol.WindowsNativeWDAC:
	default:
		o.WindowsNative = protocol.WindowsNativeOff
	}
	return o
}

// Lookup finds a capability by name.
func Lookup(name string) (Info, bool) {
	for _, c := range Catalogue {
		if c.Name == name {
			return c, true
		}
	}
	return Info{}, false
}

// ErrInvalidOptions wraps every options refusal; the message names the field.
var ErrInvalidOptions = errors.New("itops: invalid options")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidOptions, fmt.Sprintf(format, a...))
}

// Option limits.
const (
	MaxIsolationAllow     = 32
	DefaultIsolationHours = 72
	MaxIsolationHours     = int(protocol.MaxIsolation / time.Hour)
	DefaultRetrievalMB    = 25
	MaxRetrievalMB        = 100
	DefaultKeepDays       = 7
	MaxKeepDays           = 30
	MaxFIMExtraPaths      = 50
	maxPathLen            = 1024
	maxOpaqueOptions      = 4096
)

// IsolationOptions are device isolation's settings.
type IsolationOptions struct {
	Allow    []protocol.IsolationAllow `json:"allow"`
	AllowDNS bool                      `json:"allow_dns"`
	MaxHours int                       `json:"max_hours"`
}

// RetrievalOptions are file retrieval's settings.
type RetrievalOptions struct {
	NotifyEmployee bool `json:"notify_employee"`
	MaxMB          int  `json:"max_mb"`
	KeepDays       int  `json:"keep_days"`
}

// FIMOptions are FIM's settings.
type FIMOptions struct {
	ExtraPaths []string `json:"extra_paths"`
}

// Defaults returns a capability's options with nothing set.
func Defaults(name string) json.RawMessage {
	out, err := Normalize(name, nil)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return out
}

// Normalize checks a capability's options and fills in defaults, returning
// the canonical JSON to store. Empty input means the defaults. Unknown fields
// are refused for the capabilities this package owns; remote connect and
// script execution keep a small opaque object their own features validate.
func Normalize(name string, raw json.RawMessage) (json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	strict := func(into any) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(into); err != nil {
			return invalid("%v", err)
		}
		return nil
	}
	switch name {
	case protocol.CapabilityDeviceIsolation:
		var o IsolationOptions
		if err := strict(&o); err != nil {
			return nil, err
		}
		if o.MaxHours == 0 {
			o.MaxHours = DefaultIsolationHours
		}
		if o.MaxHours < 1 || o.MaxHours > MaxIsolationHours {
			return nil, invalid("max_hours must be between 1 and %d", MaxIsolationHours)
		}
		if len(o.Allow) > MaxIsolationAllow {
			return nil, invalid("at most %d exceptions", MaxIsolationAllow)
		}
		if o.Allow == nil {
			o.Allow = []protocol.IsolationAllow{}
		}
		for i := range o.Allow {
			a := &o.Allow[i]
			a.Host = strings.TrimSpace(a.Host)
			a.Note = strings.TrimSpace(a.Note)
			if err := checkAllowHost(a.Host); err != nil {
				return nil, invalid("exception %d: %v", i+1, err)
			}
			if a.Port < 0 || a.Port > 65535 {
				return nil, invalid("exception %d: port must be between 1 and 65535", i+1)
			}
			if len(a.Note) > 200 {
				return nil, invalid("exception %d: the note is too long", i+1)
			}
		}
		return json.Marshal(o)
	case protocol.CapabilityFileRetrieval:
		var o RetrievalOptions
		if err := strict(&o); err != nil {
			return nil, err
		}
		if o.MaxMB == 0 {
			o.MaxMB = DefaultRetrievalMB
		}
		if o.KeepDays == 0 {
			o.KeepDays = DefaultKeepDays
		}
		if o.MaxMB < 1 || o.MaxMB > MaxRetrievalMB {
			return nil, invalid("max_mb must be between 1 and %d", MaxRetrievalMB)
		}
		if o.KeepDays < 1 || o.KeepDays > MaxKeepDays {
			return nil, invalid("keep_days must be between 1 and %d", MaxKeepDays)
		}
		return json.Marshal(o)
	case protocol.CapabilityFIM:
		var o FIMOptions
		if err := strict(&o); err != nil {
			return nil, err
		}
		if len(o.ExtraPaths) > MaxFIMExtraPaths {
			return nil, invalid("at most %d extra paths", MaxFIMExtraPaths)
		}
		paths := make([]string, 0, len(o.ExtraPaths))
		seen := map[string]bool{}
		for _, p := range o.ExtraPaths {
			p = strings.TrimSpace(p)
			if p == "" || seen[p] {
				continue
			}
			if len(p) > maxPathLen || strings.ContainsAny(p, "\x00\n\r") {
				return nil, invalid("%q is not a usable path", p)
			}
			if !(strings.HasPrefix(p, "/") || (len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')) ||
				strings.HasPrefix(p, `%`)) {
				return nil, invalid("%q must be an absolute path", p)
			}
			seen[p] = true
			paths = append(paths, p)
		}
		o.ExtraPaths = paths
		return json.Marshal(o)
	case protocol.CapabilityAppControl:
		var o AppControlOptions
		if err := strict(&o); err != nil {
			return nil, err
		}
		switch o.Mode {
		case "":
			o.Mode = protocol.AppControlAudit
		case protocol.AppControlAudit, protocol.AppControlEnforce, protocol.AppControlLearning:
		default:
			return nil, invalid("mode must be learning, audit or enforce")
		}
		switch o.List {
		case "":
			o.List = protocol.AppListBlock
		case protocol.AppListBlock, protocol.AppListAllow:
		default:
			return nil, invalid("list must be block or allow")
		}
		switch o.WindowsNative {
		case protocol.WindowsNativeOff, protocol.WindowsNativeAuto, protocol.WindowsNativeAppLocker, protocol.WindowsNativeWDAC:
		default:
			return nil, invalid("windows_native must be empty, auto, applocker or wdac")
		}
		return json.Marshal(o)
	case protocol.CapabilityNetworkScan:
		var o NetworkScanOptions
		if err := strict(&o); err != nil {
			return nil, err
		}
		if o.IntervalHours == 0 {
			o.IntervalHours = protocol.NetworkScanDefaultIntervalHours
		}
		if o.RatePerSecond == 0 {
			o.RatePerSecond = protocol.NetworkScanDefaultRate
		}
		if o.IntervalHours < protocol.NetworkScanMinIntervalHours || o.IntervalHours > protocol.NetworkScanMaxIntervalHours {
			return nil, invalid("interval_hours must be between %d and %d", protocol.NetworkScanMinIntervalHours, protocol.NetworkScanMaxIntervalHours)
		}
		if o.RatePerSecond < 1 || o.RatePerSecond > protocol.NetworkScanMaxRate {
			return nil, invalid("rate_per_second must be between 1 and %d", protocol.NetworkScanMaxRate)
		}
		return json.Marshal(o)
	case protocol.CapabilityRemoteConnect, protocol.CapabilityScriptExecution:
		var o map[string]any
		if err := json.Unmarshal(raw, &o); err != nil || o == nil {
			return nil, invalid("options must be a JSON object")
		}
		out, err := json.Marshal(o)
		if err != nil {
			return nil, invalid("%v", err)
		}
		if len(out) > maxOpaqueOptions {
			return nil, invalid("options are too large")
		}
		return out, nil
	}
	return nil, invalid("unknown capability %q", name)
}

// checkAllowHost accepts an IP address, a CIDR block or a DNS name.
func checkAllowHost(h string) error {
	if h == "" {
		return errors.New("a host is required")
	}
	if len(h) > 253 {
		return errors.New("the host is too long")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if p, err := netip.ParsePrefix(h); err == nil {
		// A block wide enough to be "the internet" would make the isolation
		// pointless; refuse the obvious ones rather than discover it later.
		if p.Bits() < 8 && p.Addr().Is4() || p.Bits() < 16 && p.Addr().Is6() {
			return fmt.Errorf("%s is too wide to be an exception", h)
		}
		return nil
	}
	labels := strings.Split(strings.TrimSuffix(h, "."), ".")
	if len(labels) < 2 {
		return fmt.Errorf("%q is not an address, a CIDR block or a full host name", h)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("%q is not a valid host name", h)
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("%q is not a valid host name", h)
			}
		}
	}
	return nil
}

// IsolationOptionsOf reads stored isolation options, defaults on anything
// unreadable.
func IsolationOptionsOf(raw json.RawMessage) IsolationOptions {
	o := IsolationOptions{MaxHours: DefaultIsolationHours, Allow: []protocol.IsolationAllow{}}
	if norm, err := Normalize(protocol.CapabilityDeviceIsolation, raw); err == nil {
		_ = json.Unmarshal(norm, &o)
	}
	return o
}

// RetrievalOptionsOf reads stored file retrieval options.
func RetrievalOptionsOf(raw json.RawMessage) RetrievalOptions {
	o := RetrievalOptions{MaxMB: DefaultRetrievalMB, KeepDays: DefaultKeepDays}
	if norm, err := Normalize(protocol.CapabilityFileRetrieval, raw); err == nil {
		_ = json.Unmarshal(norm, &o)
	}
	return o
}

// FIMOptionsOf reads stored FIM options.
func FIMOptionsOf(raw json.RawMessage) FIMOptions {
	var o FIMOptions
	if norm, err := Normalize(protocol.CapabilityFIM, raw); err == nil {
		_ = json.Unmarshal(norm, &o)
	}
	return o
}
