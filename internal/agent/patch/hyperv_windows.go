package agent

import (
	"context"
	"time"

	"golang.org/x/sys/windows/registry"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// hyperVInventory is the one reader of Hyper-V on this host, for both
// server consumers of the inventory: infrastructure patching reads the role
// (kind "hypervisor", id "hyper-v") and the connected-tools VM list reads
// the guests (kind "hyperv_vm", hyperv.go). Two readers used to answer the
// same question separately -- the registry for the role, Get-VM for the
// guests -- and could disagree about whether this is a Hyper-V host at all;
// now the role decides, and the guests are read only on a host that has it.
// Best effort: no role, or a failing cmdlet, reports no guests.
func hyperVInventory(ctx context.Context) []patchtypes.InventoryItem {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\vmms`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	k.Close()
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := powershell(cctx, hyperVScript)
	if err != nil {
		out = nil
	}
	return hyperVHostItems(out)
}
