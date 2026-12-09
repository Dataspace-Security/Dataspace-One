package agent

import (
	"errors"
	"fmt"
	"sync"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Windows Update for Business (PRD 7.5).
//
// The signed ops document carries this device's ring deferrals; the agent
// writes them as the documented Windows Update policy values, the registry
// form of the Update policy CSP that Group Policy also writes:
//
//	HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate
//	  DeferQualityUpdates = 1, DeferQualityUpdatesPeriodInDays = 0..30
//	  DeferFeatureUpdates = 1, DeferFeatureUpdatesPeriodInDays = 0..365
//
// so Windows' own Windows Update holds updates back by the same ring order
// as DSS One deployments. What it wrote is recorded under the agent's own key
// (wufbMarkerKey): when the tenant turns WUfB off the agent removes only the
// values it wrote and that still hold what it wrote, never a value Group
// Policy or Intune set. The values in force are reported (inventory kind
// "wufb"), with who set them.

const (
	wufbPolicyKey = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
	wufbMarkerKey = `SOFTWARE\DSS One\WUfB`
)

// wufbValueNames are the policy values the agent manages.
var wufbValueNames = []string{
	"DeferQualityUpdates", "DeferQualityUpdatesPeriodInDays",
	"DeferFeatureUpdates", "DeferFeatureUpdatesPeriodInDays",
}

// wufbRegistry is the part of HKLM the applier touches (a fake in tests).
type wufbRegistry interface {
	GetDWORD(key, name string) (uint32, bool)
	SetDWORD(key, name string, v uint32) error
	DeleteValue(key, name string) error
}

// wufbWant is what a policy asks for, value by value.
func wufbWant(p protocol.WUfBPolicy) (map[string]uint32, error) {
	if p.QualityDeferralDays < 0 || p.QualityDeferralDays > 30 || p.FeatureDeferralDays < 0 || p.FeatureDeferralDays > 365 {
		return nil, fmt.Errorf("deferral out of the range Windows accepts (quality %d, feature %d)", p.QualityDeferralDays, p.FeatureDeferralDays)
	}
	return map[string]uint32{
		"DeferQualityUpdates": 1, "DeferQualityUpdatesPeriodInDays": uint32(p.QualityDeferralDays),
		"DeferFeatureUpdates": 1, "DeferFeatureUpdatesPeriodInDays": uint32(p.FeatureDeferralDays),
	}, nil
}

// applyWUfB brings the registry to the policy (nil: remove what the agent
// wrote) and returns the report item read back afterwards.
func applyWUfB(reg wufbRegistry, p *protocol.WUfBPolicy) (patchtypes.InventoryItem, error) {
	var errs []error
	if p != nil {
		want, err := wufbWant(*p)
		if err != nil {
			return wufbReport(reg, p), err
		}
		for _, name := range wufbValueNames {
			if cur, ok := reg.GetDWORD(wufbPolicyKey, name); ok && cur == want[name] {
				// Already so; still record it as ours below.
			} else if err := reg.SetDWORD(wufbPolicyKey, name, want[name]); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				continue
			}
			if err := reg.SetDWORD(wufbMarkerKey, name, want[name]); err != nil {
				errs = append(errs, fmt.Errorf("record %s: %w", name, err))
			}
		}
	} else {
		for _, name := range wufbValueNames {
			wrote, ours := reg.GetDWORD(wufbMarkerKey, name)
			if !ours {
				continue
			}
			if cur, ok := reg.GetDWORD(wufbPolicyKey, name); ok && cur == wrote {
				if err := reg.DeleteValue(wufbPolicyKey, name); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", name, err))
					continue
				}
			}
			if err := reg.DeleteValue(wufbMarkerKey, name); err != nil {
				errs = append(errs, fmt.Errorf("forget %s: %w", name, err))
			}
		}
	}
	return wufbReport(reg, p), errors.Join(errs...)
}

// wufbReport reads the values in force. Source says who set them: "dssone"
// when every value is what the agent wrote, "other" when a deferral is set
// some other way (Group Policy, Intune), "none" when nothing is deferred.
// Name is the ring the agent was told, "" when WUfB is off for this device.
func wufbReport(reg wufbRegistry, p *protocol.WUfBPolicy) patchtypes.InventoryItem {
	vals := map[string]uint32{}
	set, ours := 0, 0
	for _, name := range wufbValueNames {
		v, ok := reg.GetDWORD(wufbPolicyKey, name)
		if !ok {
			continue
		}
		vals[name] = v
		set++
		if w, mine := reg.GetDWORD(wufbMarkerKey, name); mine && w == v {
			ours++
		}
	}
	source := "none"
	switch {
	case set > 0 && ours == set && set == len(wufbValueNames):
		source = "dssone"
	case set > 0:
		source = "other"
	}
	q, f := "off", "off"
	if vals["DeferQualityUpdates"] == 1 {
		q = fmt.Sprint(vals["DeferQualityUpdatesPeriodInDays"])
	}
	if vals["DeferFeatureUpdates"] == 1 {
		f = fmt.Sprint(vals["DeferFeatureUpdatesPeriodInDays"])
	}
	ring := ""
	if p != nil {
		ring = p.Ring
	}
	return patchtypes.InventoryItem{Kind: kindWUfB, ID: "policy", Name: ring, Version: "quality=" + q + ";feature=" + f, Source: source}
}

// wufbRing is the ring of the policy last applied ("" when none), for the
// inventory report.
var wufbRing struct {
	sync.Mutex
	name string
}

// wufbInventory is the WUfB report for the Windows inventory: the values
// in force, read now.
func wufbInventory() []patchtypes.InventoryItem {
	reg := nativeWUfBRegistry()
	if reg == nil {
		return nil
	}
	wufbRing.Lock()
	ring := wufbRing.name
	wufbRing.Unlock()
	var p *protocol.WUfBPolicy
	if ring != "" {
		p = &protocol.WUfBPolicy{Ring: ring}
	}
	return []patchtypes.InventoryItem{wufbReport(reg, p)}
}

// ApplyWUfB applies this device's Windows Update for Business policy from
// the ops document (nil: WUfB is off for it). It does nothing on an OS
// without Windows Update.
func ApplyWUfB(p *protocol.WUfBPolicy) error {
	reg := nativeWUfBRegistry()
	if reg == nil {
		return nil
	}
	_, err := applyWUfB(reg, p)
	wufbRing.Lock()
	wufbRing.name = ""
	if p != nil {
		wufbRing.name = p.Ring
	}
	wufbRing.Unlock()
	return err
}
