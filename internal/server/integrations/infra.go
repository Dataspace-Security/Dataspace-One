package integrations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// --- VMware vCenter ------------------------------------------------------------
//
// The vSphere Automation REST API (/api, vCenter 7.0 U2 and later), as a
// read-only user. POST /api/session with the user's password returns a
// session id; DELETE /api/session ends it after the read.
//
// Read: GET /api/vcenter/host for the ESXi hosts, then for each host GET
// /api/vcenter/vm?hosts=<host> (listing per host keeps each answer under
// vCenter's 4000-row list limit and says which host a VM runs on). For each
// VM: GET /api/vcenter/vm/{vm} for its BIOS UUID and NIC MACs, GET
// .../guest/identity for the guest's own host name and address (only while
// VMware Tools runs), and GET .../tools for the Tools version and whether
// vCenter considers it current.
//
// Matching: a VMware VM's BIOS serial, as Windows and Linux report it, is
// "VMware-" and its BIOS UUID's bytes, so the serial an agent reports
// matches the VM exactly; MAC and guest host name are the fallbacks.

func vcenterLogin(ctx context.Context, c Conn) (*http.Client, http.Header, func(), error) {
	hc := httpClient(c)
	base := baseOf(c.URL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/session", nil)
	if err != nil {
		return nil, nil, nil, err
	}
	req.SetBasicAuth(c.Config.Username, string(c.Secret))
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, nil, nil, fmt.Errorf("integrations: could not reach vCenter: %w", err)
	}
	defer resp.Body.Close()
	var token string
	if resp.StatusCode/100 != 2 {
		return nil, nil, nil, &apiError{Status: resp.StatusCode, Vendor: "vCenter", Reason: "the session was refused"}
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 4096)).Decode(&token); err != nil || token == "" {
		return nil, nil, nil, errors.New("integrations: vCenter answered the sign-in without a session id")
	}
	h := http.Header{}
	h.Set("vmware-api-session-id", token)
	logout := func() {
		req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodDelete, base+"/api/session", nil)
		if err == nil {
			req.Header = h.Clone()
			if resp, err := hc.Do(req); err == nil {
				resp.Body.Close()
			}
		}
		hc.CloseIdleConnections()
	}
	return hc, h, logout, nil
}

// VMwareSerial is the BIOS serial a VMware guest reports for a BIOS UUID:
// "VMware-42 1a 2b 3c 4d 5e 6f 70-81 92 a3 b4 c5 d6 e7 f8".
func VMwareSerial(biosUUID string) string {
	hex := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(biosUUID), "-", ""))
	if len(hex) != 32 {
		return ""
	}
	for _, r := range hex {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return ""
		}
	}
	pairs := func(s string) string {
		out := make([]string, 0, 8)
		for i := 0; i < len(s); i += 2 {
			out = append(out, s[i:i+2])
		}
		return strings.Join(out, " ")
	}
	return "VMware-" + pairs(hex[:16]) + "-" + pairs(hex[16:])
}

func readVCenter(ctx context.Context, c Conn) ([]Asset, error) {
	hc, h, logout, err := vcenterLogin(ctx, c)
	if err != nil {
		return nil, err
	}
	defer logout()
	base := baseOf(c.URL)
	const vendor = "vCenter"

	var hosts []struct {
		Host            string `json:"host"`
		Name            string `json:"name"`
		ConnectionState string `json:"connection_state"`
		PowerState      string `json:"power_state"`
	}
	if err := do(ctx, hc, vendor, http.MethodGet, base+"/api/vcenter/host", h, nil, &hosts); err != nil {
		return nil, err
	}
	var out []Asset
	for _, hst := range hosts {
		out = append(out, Asset{ExternalID: hst.Host, Kind: AssetHypervisorHost, Hostname: hst.Name,
			State: hst.ConnectionState, OS: "VMware ESXi",
			Details: map[string]any{"power_state": hst.PowerState}})

		var vms []struct {
			VM         string `json:"vm"`
			Name       string `json:"name"`
			PowerState string `json:"power_state"`
			CPUCount   int    `json:"cpu_count"`
			MemoryMiB  int    `json:"memory_size_MiB"`
		}
		if err := do(ctx, hc, vendor, http.MethodGet, base+"/api/vcenter/vm?hosts="+url.QueryEscape(hst.Host), h, nil, &vms); err != nil {
			return nil, err
		}
		for _, vm := range vms {
			if len(out) >= MaxAssets {
				return out, nil
			}
			a := Asset{ExternalID: vm.VM, Kind: AssetVM, Hostname: vm.Name, State: vm.PowerState,
				Details: map[string]any{"host": hst.Name, "cpu_count": vm.CPUCount, "memory_mib": vm.MemoryMiB, "vm_name": vm.Name}}

			var info struct {
				GuestOS  string `json:"guest_OS"`
				Identity struct {
					BIOSUUID string `json:"bios_uuid"`
				} `json:"identity"`
				NICs map[string]struct {
					MAC string `json:"mac_address"`
				} `json:"nics"`
			}
			if err := do(ctx, hc, vendor, http.MethodGet, base+"/api/vcenter/vm/"+url.PathEscape(vm.VM), h, nil, &info); err == nil {
				a.Serial = VMwareSerial(info.Identity.BIOSUUID)
				a.OS = info.GuestOS
				keys := make([]string, 0, len(info.NICs))
				for k := range info.NICs {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if mac := NormalizeMAC(info.NICs[k].MAC); mac != "" {
						a.MAC = mac
						break
					}
				}
			}
			// Only answers while Tools runs in the guest; a 503 is normal
			// for a powered-off VM and leaves the vCenter name in place.
			var ident struct {
				HostName  string `json:"host_name"`
				IPAddress string `json:"ip_address"`
				FullName  struct {
					Default string `json:"default_message"`
				} `json:"full_name"`
			}
			if vm.PowerState == "POWERED_ON" {
				if err := do(ctx, hc, vendor, http.MethodGet, base+"/api/vcenter/vm/"+url.PathEscape(vm.VM)+"/guest/identity", h, nil, &ident); err == nil {
					if ident.HostName != "" {
						a.Hostname = ident.HostName
					}
					a.IP = ident.IPAddress
					if ident.FullName.Default != "" {
						a.OS = ident.FullName.Default
					}
				}
			}
			var tools struct {
				Version       string `json:"version"`
				VersionNumber int    `json:"version_number"`
				VersionStatus string `json:"version_status"`
				RunState      string `json:"run_state"`
			}
			if err := do(ctx, hc, vendor, http.MethodGet, base+"/api/vcenter/vm/"+url.PathEscape(vm.VM)+"/tools", h, nil, &tools); err == nil {
				v := tools.Version
				if v == "" && tools.VersionNumber > 0 {
					v = strconv.Itoa(tools.VersionNumber)
				}
				a.Details["tools_version"] = v
				a.Details["tools_status"] = tools.VersionStatus
				a.Details["tools_running"] = tools.RunState
			}
			out = append(out, a)
		}
	}
	return out, nil
}

func testVCenter(ctx context.Context, c Conn) (string, error) {
	hc, h, logout, err := vcenterLogin(ctx, c)
	if err != nil {
		return "", err
	}
	defer logout()
	var hosts []map[string]any
	if err := do(ctx, hc, "vCenter", http.MethodGet, baseOf(c.URL)+"/api/vcenter/host", h, nil, &hosts); err != nil {
		return "", err
	}
	return fmt.Sprintf("Connected to vCenter as %s; %d ESXi hosts are visible.", c.Config.Username, len(hosts)), nil
}

// --- Proxmox VE ----------------------------------------------------------------
//
// The Proxmox VE API (/api2/json) with an API token: the header
// "Authorization: PVEAPIToken=user@realm!name=<uuid>". The PVEAuditor role
// on / is enough.
//
// Read: GET /api2/json/nodes for the hypervisor hosts, GET
// /api2/json/cluster/resources?type=vm for every VM (qemu) and container
// (lxc) in the cluster in one call, and for each one its config
// (/nodes/{node}/{qemu|lxc}/{vmid}/config) for the first NIC's MAC and the
// SMBIOS serial when one is set.

func pveHeader(c Conn) http.Header {
	h := http.Header{}
	h.Set("Authorization", "PVEAPIToken="+c.Config.TokenID+"="+string(c.Secret))
	return h
}

// netMAC reads a Proxmox netN value: "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0"
// (qemu) or "name=eth0,bridge=vmbr0,hwaddr=AA:BB:...,ip=dhcp" (lxc).
func netMAC(v string) string {
	for _, part := range strings.Split(v, ",") {
		_, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if mac := NormalizeMAC(val); mac != "" {
			return mac
		}
	}
	return ""
}

// smbiosSerial reads "uuid=...,serial=XYZ" from a qemu smbios1 value. A
// base64=1 flag means the values are base64; that case is left out rather
// than decoded wrongly.
func smbiosSerial(v string) string {
	if strings.Contains(v, "base64=1") {
		return ""
	}
	for _, part := range strings.Split(v, ",") {
		if k, val, ok := strings.Cut(part, "="); ok && k == "serial" {
			return val
		}
	}
	return ""
}

func readProxmox(ctx context.Context, c Conn) ([]Asset, error) {
	hc := httpClient(c)
	defer hc.CloseIdleConnections()
	base := baseOf(c.URL) + "/api2/json"
	h := pveHeader(c)
	const vendor = "Proxmox VE"

	var nodes struct {
		Data []struct {
			Node   string `json:"node"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := do(ctx, hc, vendor, http.MethodGet, base+"/nodes", h, nil, &nodes); err != nil {
		return nil, err
	}
	var out []Asset
	for _, n := range nodes.Data {
		out = append(out, Asset{ExternalID: "node/" + n.Node, Kind: AssetHypervisorHost, Hostname: n.Node,
			State: n.Status, OS: "Proxmox VE", Details: map[string]any{}})
	}

	var res struct {
		Data []struct {
			Type   string `json:"type"`
			Node   string `json:"node"`
			VMID   int    `json:"vmid"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := do(ctx, hc, vendor, http.MethodGet, base+"/cluster/resources?type=vm", h, nil, &res); err != nil {
		return nil, err
	}
	for _, r := range res.Data {
		if len(out) >= MaxAssets {
			break
		}
		if r.Type != "qemu" && r.Type != "lxc" {
			continue
		}
		kind := AssetVM
		if r.Type == "lxc" {
			kind = AssetContainer
		}
		id := strconv.Itoa(r.VMID)
		a := Asset{ExternalID: r.Node + "/" + r.Type + "/" + id, Kind: kind, Hostname: r.Name, State: r.Status,
			Details: map[string]any{"host": r.Node, "vmid": r.VMID, "vm_name": r.Name}}
		var cfg struct {
			Data map[string]any `json:"data"`
		}
		u := base + "/nodes/" + url.PathEscape(r.Node) + "/" + r.Type + "/" + id + "/config"
		if err := do(ctx, hc, vendor, http.MethodGet, u, h, nil, &cfg); err == nil {
			for i := 0; i < 8 && a.MAC == ""; i++ {
				if v, ok := cfg.Data["net"+strconv.Itoa(i)].(string); ok {
					a.MAC = netMAC(v)
				}
			}
			if v, ok := cfg.Data["smbios1"].(string); ok {
				a.Serial = smbiosSerial(v)
			}
			if v, ok := cfg.Data["ostype"].(string); ok {
				a.OS = v
			}
			if v, ok := cfg.Data["hostname"].(string); ok && v != "" {
				a.Hostname = v
			}
		}
		out = append(out, a)
	}
	return out, nil
}

func testProxmox(ctx context.Context, c Conn) (string, error) {
	hc := httpClient(c)
	defer hc.CloseIdleConnections()
	var v struct {
		Data struct {
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := do(ctx, hc, "Proxmox VE", http.MethodGet, baseOf(c.URL)+"/api2/json/version", pveHeader(c), nil, &v); err != nil {
		return "", err
	}
	var nodes struct {
		Data []map[string]any `json:"data"`
	}
	if err := do(ctx, hc, "Proxmox VE", http.MethodGet, baseOf(c.URL)+"/api2/json/nodes", pveHeader(c), nil, &nodes); err != nil {
		return "", err
	}
	return fmt.Sprintf("Connected to Proxmox VE %s with token %s; %d nodes are visible.", v.Data.Version, c.Config.TokenID, len(nodes.Data)), nil
}

// --- Hyper-V -------------------------------------------------------------------

// HyperVInventoryKind is the agent inventory kind a Hyper-V host reports
// each VM as (internal/agent/patch, Get-VM): ID the VM's GUID, Name its
// name, Version its state, MAC its first network adapter's address and
// Serial its BIOS serial, when readable.
const HyperVInventoryKind = "hyperv_vm"
