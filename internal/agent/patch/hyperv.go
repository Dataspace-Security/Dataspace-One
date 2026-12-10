package agent

import (
	"encoding/json"
	"net"
	"strings"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// Hyper-V guests (PRD Part D 20). A Windows host with the Hyper-V role
// reports each of its VMs as inventory kind "hyperv_vm", so the server can
// list them beside vCenter's and Proxmox's and match each VM to the agent
// running inside it. Read-only: Get-VM, Get-VMNetworkAdapter and the
// Msvm_VirtualSystemSettingData class for the BIOS serial the guest sees.
// A host without the role (no Get-VM) reports nothing.

const kindHyperVVM = "hyperv_vm" // ID: VM GUID; Name: VM name; Version: state; MAC, Serial

// hyperVScript prints the host's VMs as a JSON array.
const hyperVScript = `$ErrorActionPreference = 'Stop'
if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) { '[]'; return }
$serial = @{}
try {
  $f = "VirtualSystemType='Microsoft:Hyper-V:System:Realized'"
  Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemSettingData -Filter $f |
    ForEach-Object { $serial[$_.VirtualSystemIdentifier.ToString().ToLower()] = $_.BIOSSerialNumber }
} catch {}
$o = @(Get-VM | ForEach-Object {
  $mac = ''
  try { $mac = (Get-VMNetworkAdapter -VM $_ | Select-Object -First 1).MacAddress } catch {}
  [pscustomobject]@{ id = $_.VMId.ToString(); name = $_.Name; state = $_.State.ToString();
    mac = $mac; serial = $serial[$_.VMId.ToString().ToLower()] }
})
ConvertTo-Json -InputObject $o -Compress -Depth 3
`

// parseHyperV reads hyperVScript's answer. A VM with no id is dropped; the
// MAC (Hyper-V prints 00155D0A0B0C) is normalised to aa:bb:cc:dd:ee:ff.
func parseHyperV(out []byte) []patchtypes.InventoryItem {
	var vms []struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		State  string `json:"state"`
		MAC    string `json:"mac"`
		Serial string `json:"serial"`
	}
	if json.Unmarshal(out, &vms) != nil {
		// ConvertTo-Json -InputObject @(x) is an array, but an older
		// PowerShell can still print one object for one VM.
		var one struct {
			ID, Name, State, MAC, Serial string
		}
		if json.Unmarshal(out, &one) != nil || one.ID == "" {
			return nil
		}
		vms = append(vms, struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			State  string `json:"state"`
			MAC    string `json:"mac"`
			Serial string `json:"serial"`
		}{one.ID, one.Name, one.State, one.MAC, one.Serial})
	}
	var items []patchtypes.InventoryItem
	for _, v := range vms {
		id := strings.ToLower(strings.TrimSpace(v.ID))
		if id == "" || len(id) > 64 {
			continue
		}
		items = append(items, patchtypes.InventoryItem{Kind: kindHyperVVM, ID: id,
			Name: strings.TrimSpace(v.Name), Version: strings.TrimSpace(v.State), Source: "hyperv",
			MAC: hyperVMAC(v.MAC), Serial: strings.TrimSpace(v.Serial)})
	}
	return items
}

// hyperVHostItems is a Hyper-V host's inventory: the role, then its guests
// as hyperVScript read them (out may be nil when the read failed). The host
// is patched with the OS, so the role's version is only "installed"; its
// build is the OS build the check-in already carries.
func hyperVHostItems(out []byte) []patchtypes.InventoryItem {
	items := []patchtypes.InventoryItem{{Kind: kindHypervisor, ID: "hyper-v", Name: "vmms", Version: "installed"}}
	if out != nil {
		items = append(items, parseHyperV(out)...)
	}
	return items
}

func hyperVMAC(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "-", ""))
	if len(s) == 12 && !strings.Contains(s, ":") {
		s = s[0:2] + ":" + s[2:4] + ":" + s[4:6] + ":" + s[6:8] + ":" + s[8:10] + ":" + s[10:12]
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw.String() == "00:00:00:00:00:00" {
		return ""
	}
	return hw.String()
}
