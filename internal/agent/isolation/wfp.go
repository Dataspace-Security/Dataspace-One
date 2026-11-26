package isolation

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Windows: scoping the control path to the agent with the Windows Filtering
// Platform.
//
// netsh writes Windows Firewall rules, and a Windows Firewall rule cannot say
// "every program but the agent" (see netsh.go). The Windows Filtering Platform
// underneath it can: the agent's service adds filters of its own, from user
// mode through fwpuclnt.dll (no kernel driver), under a provider and a
// sublayer of its own (wfpProviderKey, wfpSublayerKey). For each control path
// destination (Endpoint.AgentOnly: the control plane and its proxy, address
// and port, TCP and UDP as on Linux and macOS) it adds, in
// FWPM_LAYER_ALE_AUTH_CONNECT_V4 or _V6:
//
//   - a PERMIT for the agent's own image (FWPM_CONDITION_ALE_APP_ID, from
//     FwpmGetAppIdFromFileName0 on the agent's executable), weight
//     wfpPermitWeight, flagged FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
//   - a BLOCK for the same address and port with no application condition,
//     weight wfpBlockWeight, so every other program is refused.
//
// Arbitration (learn.microsoft.com/windows/win32/fwp/filter-arbitration):
//
//   - Within a sublayer the matching filter of highest weight decides. The
//     agent's connection matches both filters and the permit weighs more, so
//     the agent is permitted; any other program matches only the block.
//   - Sublayers are evaluated from highest weight to lowest, every one of
//     them, and a block beats a permit. A filter's block is a hard block by
//     default (it clears FWPS_RIGHT_ACTION_WRITE), so no sublayer evaluated
//     after ours can permit what ours blocked. Our block needs no special
//     flag: it beats every soft permit anywhere, including Windows Firewall's
//     built-in outbound allow rules.
//   - Our permit carries FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, which makes it a
//     hard permit: a sublayer evaluated after ours cannot override it with an
//     ordinary block. The documentation also describes a "veto" -- a block
//     returned after a hard permit -- which still blocks (and raises an audit
//     event), so the agent does not rely on the hard permit to get past
//     Windows Firewall: the netsh rules leave these destinations out of their
//     block set altogether, as before, and the WFP filters are what keeps
//     every other program off them.
//   - Our sublayer weighs wfpSublayerWeight, the highest a sublayer can, so
//     it is evaluated before any other provider's. A third-party product
//     whose own sublayer is evaluated first (one at the same weight, which
//     WFP orders arbitrarily) and which hard-permits a program to the same
//     destination could still override our block for that program. That is
//     checked on a real machine with a third-party firewall (docs/AGENT.md).
//
// Persistence: provider, sublayer and filters are all persistent
// (FWPM_*_FLAG_PERSISTENT) and the engine session is not dynamic. A dynamic
// session would delete its filters when the agent's process ends, so a crash
// would quietly lift the scoping, which is failing open. Persistent filters
// stay through a crash, a restart and a reboot, until a release takes them
// out.
//
// Apply runs in one transaction: delete every filter under our provider, make
// sure the provider and sublayer exist, add the new filters. A restarted
// agent re-applies the same way, so applying twice leaves one set.
//
// Release enumerates the filters and deletes every one whose provider is
// ours, then the sublayer and the provider. It needs nothing kept in memory,
// so it works from a process started fresh after a crash, and from uninstall.
//
// The application id is the agent executable's path, so the permit matches
// whatever binary is at that path. The self-updater swaps the new binary in
// at the same path (selfupdate.Paths.InPlace), so an update keeps matching
// the permit, even when the restarted agent cannot re-apply.

// wfpGUID is a GUID with the layout of windows.GUID, defined here so the
// filter plan builds and is tested on every platform.
type wfpGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

func (g wfpGUID) String() string {
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", g.Data1, g.Data2, g.Data3,
		g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

// mustGUID reads "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".
func mustGUID(s string) wfpGUID {
	parts := strings.Split(s, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 ||
		len(parts[3]) != 4 || len(parts[4]) != 12 {
		panic("isolation: bad GUID " + s)
	}
	n := func(h string, bits int) uint64 {
		v, err := strconv.ParseUint(h, 16, bits)
		if err != nil {
			panic("isolation: bad GUID " + s)
		}
		return v
	}
	g := wfpGUID{Data1: uint32(n(parts[0], 32)), Data2: uint16(n(parts[1], 16)), Data3: uint16(n(parts[2], 16))}
	tail := parts[3] + parts[4]
	for i := range g.Data4 {
		g.Data4[i] = byte(n(tail[2*i:2*i+2], 8))
	}
	return g
}

// Our provider and sublayer. Fixed for good: release finds what an earlier
// agent left by these keys.
var (
	wfpProviderKey = mustGUID("cb5278c7-4cd5-459c-90a7-0b844a270289")
	wfpSublayerKey = mustGUID("a3e4dc21-808a-4240-b3d3-27754108144a")
)

// Display names, which `netsh wfp show filters` and `show state` print.
const (
	WFPProviderName = "DSS ONE device isolation"
	wfpSublayerName = "DSS ONE device isolation: control path"
)

// Layers and condition fields, from fwpmu.h.
var (
	wfpLayerConnectV4 = mustGUID("c38d57d1-05a7-4c33-904f-7fbceee60e82") // FWPM_LAYER_ALE_AUTH_CONNECT_V4
	wfpLayerConnectV6 = mustGUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4") // FWPM_LAYER_ALE_AUTH_CONNECT_V6

	wfpFieldRemoteAddr = mustGUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045") // FWPM_CONDITION_IP_REMOTE_ADDRESS
	wfpFieldRemotePort = mustGUID("c35a604d-d22b-4e1a-91b4-68f674ee674b") // FWPM_CONDITION_IP_REMOTE_PORT
	wfpFieldProtocol   = mustGUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7") // FWPM_CONDITION_IP_PROTOCOL
	wfpFieldAppID      = mustGUID("d78e1e87-8644-4ea5-9437-d809ecefc971") // FWPM_CONDITION_ALE_APP_ID
)

// Flags and actions, from fwpmtypes.h and fwptypes.h.
const (
	wfpFlagPersistent       = 0x00000001 // FWPM_{PROVIDER,SUBLAYER,FILTER}_FLAG_PERSISTENT
	wfpFlagClearActionRight = 0x00000008 // FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT

	wfpActionBlock  = 0x00001001 // FWP_ACTION_BLOCK
	wfpActionPermit = 0x00001002 // FWP_ACTION_PERMIT
)

// Weights. A sublayer's weight is a UINT16; a filter's is given as an FWP_UINT8
// from 0 to 15, which the engine spreads over the sublayer's range.
const (
	wfpSublayerWeight = 0xFFFF
	wfpPermitWeight   = 15
	wfpBlockWeight    = 1
)

const (
	ipProtoTCP = 6
	ipProtoUDP = 17
)

// wfpCondKind says what a condition matches. Conditions on the same field are
// ORed by the engine, conditions on different fields ANDed.
type wfpCondKind int

const (
	wfpCondProtocol wfpCondKind = iota + 1
	wfpCondRemoteAddr
	wfpCondRemotePort
	wfpCondAppID
)

// wfpCondition is one equality condition.
type wfpCondition struct {
	Kind     wfpCondKind
	Protocol uint8        // wfpCondProtocol
	Addr     netip.Prefix // wfpCondRemoteAddr
	Port     uint16       // wfpCondRemotePort
	AppPath  string       // wfpCondAppID: the executable, turned into an app id when added
}

// Field is the condition's field key.
func (c wfpCondition) Field() wfpGUID {
	switch c.Kind {
	case wfpCondProtocol:
		return wfpFieldProtocol
	case wfpCondRemoteAddr:
		return wfpFieldRemoteAddr
	case wfpCondRemotePort:
		return wfpFieldRemotePort
	case wfpCondAppID:
		return wfpFieldAppID
	}
	return wfpGUID{}
}

// wfpFilter is one filter to add under our provider and sublayer.
type wfpFilter struct {
	Name       string
	Layer      wfpGUID
	Action     uint32 // wfpActionPermit or wfpActionBlock
	Weight     uint8
	Flags      uint32
	Conditions []wfpCondition
}

// ErrWFPUnavailable means this build has no Windows Filtering Platform.
var ErrWFPUnavailable = errors.New("isolation: the Windows Filtering Platform is not available on this platform")

// WFPFilters is the filter plan for the control path: a permit for the agent
// image and a block for everyone else, per AgentOnly destination. image is
// the agent's executable; without it nothing can single the agent out, and it
// is an error.
func WFPFilters(plan Plan, image string) ([]wfpFilter, error) {
	if image == "" {
		return nil, errors.New("isolation: the agent's executable is unknown, so the control path cannot be limited to it")
	}
	var out []wfpFilter
	for _, e := range plan.Allow {
		if !e.AgentOnly {
			continue
		}
		layer := wfpLayerConnectV4
		if e.Prefix.Addr().Is6() {
			layer = wfpLayerConnectV6
		}
		base := []wfpCondition{
			{Kind: wfpCondRemoteAddr, Addr: e.Prefix.Masked()},
			{Kind: wfpCondProtocol, Protocol: ipProtoTCP},
			{Kind: wfpCondProtocol, Protocol: ipProtoUDP},
		}
		if e.Port > 0 && e.Port <= 65535 {
			base = append(base, wfpCondition{Kind: wfpCondRemotePort, Port: uint16(e.Port)})
		}
		permit := append(append([]wfpCondition(nil), base...), wfpCondition{Kind: wfpCondAppID, AppPath: image})
		out = append(out,
			wfpFilter{
				Name:  "DSS ONE isolation: agent to " + e.Why + " " + e.String(),
				Layer: layer, Action: wfpActionPermit, Weight: wfpPermitWeight,
				Flags:      wfpFlagPersistent | wfpFlagClearActionRight,
				Conditions: permit,
			},
			wfpFilter{
				Name:  "DSS ONE isolation: others to " + e.Why + " " + e.String(),
				Layer: layer, Action: wfpActionBlock, Weight: wfpBlockWeight,
				Flags:      wfpFlagPersistent,
				Conditions: base,
			})
	}
	return out, nil
}

// wfpEngine is the part of the filter engine isolation uses: an open
// FwpmEngineOpen0 session on Windows, a fake in tests.
type wfpEngine interface {
	Begin() error
	Commit() error
	Abort() error
	// ProviderExists and SublayerExists say whether ours is there.
	ProviderExists() (bool, error)
	SublayerExists() (bool, error)
	// AddProvider and AddSublayer add ours, persistent.
	AddProvider() error
	AddSublayer() error
	DeleteProvider() error
	DeleteSublayer() error
	// AddFilter adds f under our provider and sublayer.
	AddFilter(f wfpFilter) error
	// OurFilters is the key of every filter whose provider is ours, in any
	// layer.
	OurFilters() ([]wfpGUID, error)
	DeleteFilter(key wfpGUID) error
	Close() error
}

// wfpOpener opens the engine.
type wfpOpener func() (wfpEngine, error)

// platformWFP is the opener a backend without its own uses: the real engine
// on 64-bit Windows, ErrWFPUnavailable elsewhere. A variable so a test can
// put a fake under RemoveAll.
var platformWFP wfpOpener = openWFP

// wfpApply replaces whatever filters are under our provider with filters, in
// one transaction: either the new set is in force, or the old one still is.
func wfpApply(open wfpOpener, filters []wfpFilter) error {
	return wfpTransact(open, func(e wfpEngine) error {
		if err := wfpDeleteFilters(e); err != nil {
			return err
		}
		if ok, err := e.ProviderExists(); err != nil {
			return err
		} else if !ok {
			if err := e.AddProvider(); err != nil {
				return fmt.Errorf("add provider: %w", err)
			}
		}
		if ok, err := e.SublayerExists(); err != nil {
			return err
		} else if !ok {
			if err := e.AddSublayer(); err != nil {
				return fmt.Errorf("add sublayer: %w", err)
			}
		}
		for _, f := range filters {
			if err := e.AddFilter(f); err != nil {
				return fmt.Errorf("add filter %q: %w", f.Name, err)
			}
		}
		return nil
	})
}

// wfpRelease takes out every filter under our provider, then our sublayer and
// provider. It reads what is there from the engine, not from memory, so a
// process started after a crash cleans up as well as the one that applied.
// Nothing there is not an error.
func wfpRelease(open wfpOpener) error {
	return wfpTransact(open, func(e wfpEngine) error {
		if err := wfpDeleteFilters(e); err != nil {
			return err
		}
		if ok, err := e.SublayerExists(); err != nil {
			return err
		} else if ok {
			if err := e.DeleteSublayer(); err != nil {
				return fmt.Errorf("delete sublayer: %w", err)
			}
		}
		if ok, err := e.ProviderExists(); err != nil {
			return err
		} else if ok {
			if err := e.DeleteProvider(); err != nil {
				return fmt.Errorf("delete provider: %w", err)
			}
		}
		return nil
	})
}

func wfpDeleteFilters(e wfpEngine) error {
	keys, err := e.OurFilters()
	if err != nil {
		return fmt.Errorf("list our filters: %w", err)
	}
	for _, k := range keys {
		if err := e.DeleteFilter(k); err != nil {
			return fmt.Errorf("delete filter %s: %w", k, err)
		}
	}
	return nil
}

func wfpTransact(open wfpOpener, fn func(wfpEngine) error) (err error) {
	if open == nil {
		open = platformWFP
	}
	e, err := open()
	if err != nil {
		return err
	}
	defer func() {
		if cerr := e.Close(); err == nil && cerr != nil {
			err = cerr
		}
	}()
	if err := e.Begin(); err != nil {
		return fmt.Errorf("isolation: WFP transaction: %w", err)
	}
	if err := fn(e); err != nil {
		_ = e.Abort()
		return fmt.Errorf("isolation: WFP: %w", err)
	}
	if err := e.Commit(); err != nil {
		_ = e.Abort()
		return fmt.Errorf("isolation: WFP commit: %w", err)
	}
	return nil
}
