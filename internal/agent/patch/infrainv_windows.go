//go:build windows

package agent

import (
	"strings"

	"golang.org/x/sys/windows/registry"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// windowsInfraInventory reads IIS, SQL Server instances, the loaded CPU
// microcode revision and the Hyper-V role from the registry. No command
// runs and nothing connects to SQL Server.
func windowsInfraInventory() []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\InetStp`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		major, _, _ := k.GetIntegerValue("MajorVersion")
		minor, _, _ := k.GetIntegerValue("MinorVersion")
		k.Close()
		if v := iisVersion(major, minor); v != "" {
			items = append(items, patchtypes.InventoryItem{Kind: kindInfraWeb, ID: "iis", Name: "IIS", Version: v})
		}
	}
	items = append(items, sqlServerInstances()...)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
		ident, _, _ := k.GetStringValue("Identifier")
		vendor, _, _ := k.GetStringValue("VendorIdentifier")
		name, _, _ := k.GetStringValue("ProcessorNameString")
		rev, _, _ := k.GetBinaryValue("Update Revision")
		k.Close()
		if sig, r := windowsCPUSignature(ident, vendor), windowsUpdateRevision(rev); sig != "" && r != "" {
			items = append(items, patchtypes.InventoryItem{Kind: kindMicrocode, ID: sig, Name: strings.TrimSpace(name), Version: r})
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\vmms`, registry.QUERY_VALUE); err == nil {
		k.Close()
		// The Hyper-V host is patched with the OS: its version is the OS
		// build, which the check-in already carries.
		items = append(items, patchtypes.InventoryItem{Kind: kindHypervisor, ID: "hyper-v", Name: "vmms", Version: "installed"})
	}
	return items
}

// sqlServerInstances lists each SQL Server instance with its PatchLevel
// (the full build, e.g. 15.0.4355.3).
func sqlServerInstances() []patchtypes.InventoryItem {
	names, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil
	}
	defer names.Close()
	instances, err := names.ReadValueNames(0)
	if err != nil {
		return nil
	}
	var items []patchtypes.InventoryItem
	for _, inst := range instances {
		id, _, err := names.GetStringValue(inst)
		if err != nil {
			continue
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Microsoft SQL Server\`+id+`\Setup`, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		level, _, _ := k.GetStringValue("PatchLevel")
		k.Close()
		if level != "" {
			items = append(items, patchtypes.InventoryItem{Kind: kindInfraDB, ID: "sqlserver", Name: inst, Version: level})
		}
	}
	return items
}
