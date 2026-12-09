package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// Inventory beyond packages (PRD 7.6, 7.12, 7.13, 7.5): kernel live patching,
// fwupd firmware and the updates fwupd's metadata offers, kernel modules and
// DKMS, Mac firmware versions, the ConfigMgr client and the updates it
// manages, and the Windows Update for Business values in force. Every reader
// here is local: no tool is asked to reach the network, and a tool that is
// absent or fails adds nothing rather than failing the inventory.

// Inventory kinds.
const (
	kindLivepatch    = "livepatch"     // ID: canonical-livepatch | kpatch; Version: state
	kindLivepatchCVE = "livepatch_cve" // ID: a CVE the running kernel's live patch fixes
	kindKmod         = "kmod"          // ID: a loaded kernel module; Version: its srcversion or "loaded"
	kindDKMS         = "dkms"          // ID: module/version; Version: kernel; Name: status
	kindFirmware     = "firmware"
	kindConfigMgr    = "configmgr"        // ID: client; Version: client version; Name: site
	kindConfigMgrUpd = "configmgr_update" // ID: KB; Name: title; Version: ConfigMgr evaluation state
	kindWUfB         = "wufb"             // ID: policy; Version: quality=N;feature=M; Source: dssone | other | none
	sourceFwupd      = "fwupd"
)

// The id may sit inside a module name (kpatch_cve_2023_1234), so a "_"
// next to it is a boundary too; cvesIn checks the boundaries itself.
var cveRe = regexp.MustCompile(`(?i)CVE[-_](\d{4})[-_](\d{4,7})`)

// cvesIn finds CVE ids in free text, upper-case and de-duplicated.
func cvesIn(s string) []string {
	seen := map[string]bool{}
	var out []string
	alnum := func(i int) bool {
		if i < 0 || i >= len(s) {
			return false
		}
		b := s[i]
		return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
	}
	for _, ix := range cveRe.FindAllStringSubmatchIndex(s, -1) {
		if alnum(ix[0]-1) || (ix[1] < len(s) && s[ix[1]] >= '0' && s[ix[1]] <= '9') {
			continue
		}
		c := "CVE-" + s[ix[2]:ix[3]] + "-" + s[ix[4]:ix[5]]
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// parseCanonicalLivepatch reads `canonical-livepatch status --format json`:
// {"Status":[{"Kernel":"5.15.0-91.101-generic","Running":true,
// "Livepatch":{"CheckState":"checked","State":"applied","Version":"101.1",
// "Fixes":"* cve-2023-1234 ..."}}]}.
func parseCanonicalLivepatch(out []byte) []patchtypes.InventoryItem {
	var doc struct {
		Status []struct {
			Kernel    string `json:"Kernel"`
			Running   bool   `json:"Running"`
			Livepatch struct {
				State   string          `json:"State"`
				Version string          `json:"Version"`
				Fixes   json.RawMessage `json:"Fixes"`
			} `json:"Livepatch"`
		} `json:"Status"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	for _, s := range doc.Status {
		if !s.Running && len(doc.Status) > 1 {
			continue
		}
		state := strings.TrimSpace(s.Livepatch.State)
		if state == "" {
			state = "unknown"
		}
		items := []patchtypes.InventoryItem{{Kind: kindLivepatch, ID: "canonical-livepatch", Name: s.Kernel,
			Version: state, Source: s.Livepatch.Version}}
		// Only an applied live patch fixes anything on the running kernel.
		if state == "applied" {
			for _, c := range cvesIn(string(s.Livepatch.Fixes)) {
				items = append(items, patchtypes.InventoryItem{Kind: kindLivepatchCVE, ID: c, Name: "canonical-livepatch", Version: s.Kernel})
			}
		}
		return items
	}
	return nil
}

// parseKpatchList reads `kpatch list`:
//
//	Loaded patch modules:
//	kpatch_cve_2023_1234 [enabled]
//
//	Installed patch modules:
//	kpatch_cve_2023_1234 (5.14.0-284.el9.x86_64)
func parseKpatchList(out string) []patchtypes.InventoryItem {
	var loaded []string
	section := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "Loaded patch modules"):
			section = "loaded"
		case strings.HasPrefix(line, "Installed patch modules"):
			section = "installed"
		case line == "":
		case section == "loaded" && strings.Contains(line, "[enabled]"):
			loaded = append(loaded, strings.Fields(line)[0])
		}
	}
	state := "none"
	if len(loaded) > 0 {
		state = "applied"
	}
	items := []patchtypes.InventoryItem{{Kind: kindLivepatch, ID: "kpatch", Name: strings.Join(loaded, ","), Version: state}}
	for _, c := range cvesIn(strings.Join(loaded, " ")) {
		items = append(items, patchtypes.InventoryItem{Kind: kindLivepatchCVE, ID: c, Name: "kpatch"})
	}
	return items
}

// parseProcModules reads /proc/modules: "name size refcount deps state
// address". Only live modules count.
func parseProcModules(out string) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != "Live" {
			continue
		}
		items = append(items, patchtypes.InventoryItem{Kind: kindKmod, ID: f[0], Name: f[0], Version: "loaded"})
	}
	return items
}

// dkmsLine matches `dkms status` lines in both formats:
// "nvidia/535.129.03, 6.5.0-14-generic, x86_64: installed" (dkms 3) and
// "nvidia, 535.129.03, 6.5.0-14-generic, x86_64: installed" (dkms 2).
var dkmsLine = regexp.MustCompile(`^([^,/\s]+)[/,]\s*([^,\s]+)(?:,\s*([^,\s]+))?(?:,\s*[^:]+)?:\s*(.+)$`)

func parseDKMSStatus(out string) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	for _, line := range strings.Split(out, "\n") {
		m := dkmsLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		items = append(items, patchtypes.InventoryItem{Kind: kindDKMS, ID: m[1] + "/" + m[2], Name: strings.TrimSpace(m[4]), Version: m[3]})
	}
	return items
}

// fwupdFirmwareItems turns fwupd devices into firmware inventory: the
// device id is the identity a native fwupd package names.
func fwupdFirmwareItems(devs []fwupdDevice) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	for _, d := range devs {
		if d.DeviceID == "" || d.Version == "" {
			continue
		}
		name := strings.TrimSpace(strings.TrimSpace(d.Vendor) + " " + d.Name)
		items = append(items, patchtypes.InventoryItem{Kind: kindFirmware, ID: fwupdItemID(d.DeviceID), Name: name,
			Version: d.Version, Source: sourceFwupd})
	}
	return items
}

// parseFwupdUpdates reads `fwupdmgr get-updates --json` (from the metadata
// fwupd already holds): each device with its offered releases. The newest
// release is reported as a repo_update item, like a repository update.
func parseFwupdUpdates(out []byte) []patchtypes.InventoryItem {
	var doc struct {
		Devices []struct {
			DeviceID string `json:"DeviceId"`
			Name     string `json:"Name"`
			Releases []struct {
				Version string `json:"Version"`
			} `json:"Releases"`
		} `json:"Devices"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var items []patchtypes.InventoryItem
	for _, d := range doc.Devices {
		if d.DeviceID == "" || len(d.Releases) == 0 || d.Releases[0].Version == "" {
			continue
		}
		items = append(items, patchtypes.InventoryItem{Kind: RepoUpdateKind, ID: d.DeviceID, Name: d.Name,
			Version: d.Releases[0].Version, Source: sourceFwupd})
	}
	return items
}

// parseMacFirmware reads `system_profiler SPHardwareDataType`: Apple
// delivers Mac firmware with macOS updates, so these are inventory only.
func parseMacFirmware(out string) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	model := ""
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Model Identifier":
			model = v
		case "System Firmware Version", "Boot ROM Version":
			items = append(items, patchtypes.InventoryItem{Kind: kindFirmware, ID: "apple:system-firmware", Name: "Apple system firmware", Version: v, Source: "apple"})
		case "OS Loader Version":
			items = append(items, patchtypes.InventoryItem{Kind: kindFirmware, ID: "apple:os-loader", Name: "Apple OS loader", Version: v, Source: "apple"})
		case "SMC Version (system)":
			items = append(items, patchtypes.InventoryItem{Kind: kindFirmware, ID: "apple:smc", Name: "Apple SMC", Version: v, Source: "apple"})
		}
	}
	for i := range items {
		if model != "" {
			items[i].Name += " (" + model + ")"
		}
	}
	return items
}

// configMgrScript reports the ConfigMgr client and the software updates
// ConfigMgr has deployed to this device (root\ccm\ClientSDK
// CCM_SoftwareUpdate), from WMI on the machine.
const configMgrScript = `
$o = [ordered]@{ client = $false; version = ''; site = ''; updates = @() }
if (Get-Service -Name CcmExec -ErrorAction SilentlyContinue) {
  $o.client = $true
  try { $o.version = [string](Get-CimInstance -Namespace root\ccm -ClassName SMS_Client -ErrorAction Stop).ClientVersion } catch {}
  try { $o.site = [string](Get-CimInstance -Namespace root\ccm -ClassName SMS_Authority -ErrorAction Stop | Select-Object -First 1).Name } catch {}
  try {
    $o.updates = @(Get-CimInstance -Namespace root\ccm\ClientSDK -ClassName CCM_SoftwareUpdate -ErrorAction Stop | ForEach-Object {
      [pscustomobject]@{ kb = [string]$_.ArticleID; name = [string]$_.Name; state = [int]$_.EvaluationState } })
  } catch {}
}
ConvertTo-Json -InputObject ([pscustomobject]$o) -Compress -Depth 3
`

// parseConfigMgr reads configMgrScript's answer.
func parseConfigMgr(out []byte) []patchtypes.InventoryItem {
	var doc struct {
		Client  bool   `json:"client"`
		Version string `json:"version"`
		Site    string `json:"site"`
		Updates []struct {
			KB    string `json:"kb"`
			Name  string `json:"name"`
			State int    `json:"state"`
		} `json:"updates"`
	}
	if json.Unmarshal(out, &doc) != nil || !doc.Client {
		return nil
	}
	items := []patchtypes.InventoryItem{{Kind: kindConfigMgr, ID: "client", Name: doc.Site, Version: doc.Version, Source: "configmgr"}}
	seen := map[string]bool{}
	for _, u := range doc.Updates {
		kb := strings.TrimSpace(u.KB)
		if kb == "" {
			continue
		}
		kb = "KB" + strings.TrimPrefix(strings.ToUpper(kb), "KB")
		if seen[kb] {
			continue
		}
		seen[kb] = true
		items = append(items, patchtypes.InventoryItem{Kind: kindConfigMgrUpd, ID: kb, Name: u.Name,
			Version: configMgrState(u.State), Source: "configmgr"})
	}
	return items
}

// configMgrState names CCM_SoftwareUpdate's EvaluationState.
func configMgrState(s int) string {
	switch s {
	case 0, 1:
		return "available"
	case 2, 3, 4, 5, 6:
		return "downloading"
	case 7:
		return "installing"
	case 8, 9, 10:
		return "pending_restart"
	case 12, 13:
		return "installed"
	case 11, 14, 15, 16, 17:
		return "failed"
	}
	return "unknown"
}

// localInventoryTimeout bounds each extra reader.
const localInventoryTimeout = 30 * time.Second

// readTool runs a local reader with a timeout through a nativeRunner;
// output is kept whatever the exit status (several of these tools exit
// non-zero to say "nothing to report").
func readTool(ctx context.Context, r nativeRunner, name string, args ...string) []byte {
	if r.LookPath(name) != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, localInventoryTimeout)
	defer cancel()
	out, _, _ := r.Run(ctx, nil, name, args...)
	return out
}

// linuxExtraInventory is the Linux part: live patching, fwupd, modules and
// DKMS. readFile reads /proc/modules (a parameter for tests).
func linuxExtraInventory(ctx context.Context, r nativeRunner, readFile func(string) ([]byte, error)) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	if out := readTool(ctx, r, "canonical-livepatch", "status", "--format", "json"); len(out) > 0 {
		items = append(items, parseCanonicalLivepatch(out)...)
	} else if out := readTool(ctx, r, "kpatch", "list"); len(out) > 0 {
		items = append(items, parseKpatchList(string(out))...)
	}
	if out := readTool(ctx, r, "fwupdmgr", "get-devices", "--json", "--no-unreported-check", "--no-metadata-check"); len(out) > 0 {
		items = append(items, fwupdFirmwareItems(parseFwupdDevices(out))...)
		if up := readTool(ctx, r, "fwupdmgr", "get-updates", "--json", "--no-unreported-check", "--no-metadata-check"); len(up) > 0 {
			items = append(items, parseFwupdUpdates(up)...)
		}
	}
	if b, err := readFile("/proc/modules"); err == nil {
		items = append(items, parseProcModules(string(b))...)
	}
	if out := readTool(ctx, r, "dkms", "status"); len(out) > 0 {
		items = append(items, parseDKMSStatus(string(out))...)
	}
	return items
}
