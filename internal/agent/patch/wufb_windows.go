//go:build windows

package agent

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/windows/registry"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// hklm is the machine hive, for the WUfB applier.
type hklm struct{}

func (hklm) GetDWORD(key, name string) (uint32, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, typ, err := k.GetIntegerValue(name)
	if err != nil || typ != registry.DWORD {
		return 0, false
	}
	return uint32(v), true
}

func (hklm) SetDWORD(key, name string, v uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, key, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, v)
}

func (hklm) DeleteValue(key, name string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func nativeWUfBRegistry() wufbRegistry { return hklm{} }

// configMgrItems reports the ConfigMgr client and the updates it manages.
// Best effort: no client, or WMI unavailable, reports nothing.
func configMgrItems(ctx context.Context) []patchtypes.InventoryItem {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := powershell(cctx, configMgrScript)
	if err != nil {
		return nil
	}
	return parseConfigMgr(out)
}
