// Package avinventory finds the antivirus and EDR products on a device and,
// where it can tell, whether they exclude DSS One (Rule 22). The result
// travels in the heartbeat's health; a product that is known not to exclude
// the agent's folders is a coverage gap on the console, with the published
// exclusion list (internal/avexclusions) as the fix.
//
// It only reads. Nothing here changes another product's settings, adds an
// exclusion, or stops a service: weakening a customer's antivirus to make
// room for DSS One is not DSS One's call.
//
// What can be read differs by platform:
//
//   - Windows: Security Center's antivirus list (client SKUs), the known
//     products' services and whether they run, and Microsoft Defender's own
//     exclusions and running mode (Get-MpPreference, Get-MpComputerStatus),
//     which the agent, running as SYSTEM, may read;
//   - macOS and Linux: the known products' install folders and daemons.
//     Their exclusions are held by the vendors' consoles and are reported
//     as unknown.
package avinventory

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// product is one product the agent knows how to find.
type product struct {
	id, name string
	// services are Windows service names; any one installed is the product.
	services []string
	// paths are install folders per OS; any one present is the product.
	paths map[string][]string
	// procs are daemon process names per OS (macOS, Linux), for "running".
	procs map[string][]string
	// match finds the product in a Security Center display name.
	match []string
}

var known = []product{
	{id: "defender", name: "Microsoft Defender Antivirus", services: []string{"WinDefend"},
		paths: map[string][]string{"darwin": {"/Applications/Microsoft Defender.app"}, "linux": {"/opt/microsoft/mdatp"}},
		procs: map[string][]string{"darwin": {"wdavdaemon"}, "linux": {"wdavdaemon"}},
		match: []string{"windows defender", "microsoft defender"}},
	{id: "defender_endpoint", name: "Microsoft Defender for Endpoint (EDR sensor)", services: []string{"Sense"}},
	{id: "crowdstrike", name: "CrowdStrike Falcon", services: []string{"CSFalconService"},
		paths: map[string][]string{"darwin": {"/Applications/Falcon.app"}, "linux": {"/opt/CrowdStrike"}},
		procs: map[string][]string{"darwin": {"falcond", "com.crowdstrike.falcon.Agent"}, "linux": {"falcon-sensor"}},
		match: []string{"crowdstrike", "falcon"}},
	{id: "sentinelone", name: "SentinelOne", services: []string{"SentinelAgent"},
		paths: map[string][]string{"darwin": {"/Library/Sentinel", "/Applications/SentinelOne"}, "linux": {"/opt/sentinelone"}},
		procs: map[string][]string{"darwin": {"sentineld"}, "linux": {"s1-agent"}},
		match: []string{"sentinel"}},
	{id: "sophos", name: "Sophos Endpoint", services: []string{"SEDService", "SAVService", "Sophos MCS Agent"},
		paths: map[string][]string{"darwin": {"/Applications/Sophos"}, "linux": {"/opt/sophos-spl"}},
		procs: map[string][]string{"darwin": {"SophosScanD"}, "linux": {"sophos_threat_detector", "sophos_managementagent"}},
		match: []string{"sophos"}},
	{id: "trendmicro", name: "Trend Micro Endpoint Security", services: []string{"ntrtscan", "TMBMServer", "Trend Micro Endpoint Basecamp"},
		paths: map[string][]string{"darwin": {"/Library/Application Support/TrendMicro"}, "linux": {"/opt/ds_agent", "/opt/TrendMicro"}},
		procs: map[string][]string{"darwin": {"iCoreService"}, "linux": {"ds_agent"}},
		match: []string{"trend micro"}},
	{id: "symantec", name: "Symantec Endpoint Protection", services: []string{"SepMasterService"},
		paths: map[string][]string{"darwin": {"/Applications/Symantec Solutions"}, "linux": {"/opt/Symantec"}},
		procs: map[string][]string{"linux": {"rtvscand"}},
		match: []string{"symantec", "norton"}},
}

// SecurityCenterProduct is one antivirus Windows Security Center lists.
type SecurityCenterProduct struct {
	Name string
	On   bool
}

// DefenderState is what Microsoft Defender says about itself.
type DefenderState struct {
	ExclusionPath    []string
	ExclusionProcess []string
	// Mode is AMRunningMode: "Normal", "Passive Mode", "EDR Block Mode", ...
	Mode string
	// Hidden: Defender would not show its exclusions to this process.
	Hidden bool
}

// Probes are the per-OS readers; tests give fakes.
type Probes struct {
	// Service reports whether a Windows service is installed and running.
	Service func(name string) (installed, running bool)
	// Exists reports whether a path exists.
	Exists func(path string) bool
	// Processes are the running processes' names.
	Processes func() map[string]bool
	// SecurityCenter is Windows Security Center's antivirus list.
	SecurityCenter func(ctx context.Context) []SecurityCenterProduct
	// Defender is Defender's exclusions and mode; an error when it cannot
	// be read.
	Defender func(ctx context.Context) (DefenderState, error)
}

// Detect lists the products found under goos. required are the folders
// DSS One needs excluded on this device (its program folder and its data
// folder); Defender on Windows is checked against them.
func Detect(ctx context.Context, p Probes, goos string, required []string) []protocol.SecurityProduct {
	out := []protocol.SecurityProduct{}
	seen := map[string]int{}
	var procs map[string]bool
	if p.Processes != nil && goos != "windows" {
		procs = p.Processes()
	}
	for _, k := range known {
		found, running := false, false
		if goos == "windows" && p.Service != nil {
			for _, s := range k.services {
				inst, run := p.Service(s)
				found = found || inst
				running = running || run
			}
		}
		if goos != "windows" && p.Exists != nil {
			for _, path := range k.paths[goos] {
				if p.Exists(path) {
					found = true
				}
			}
			for _, name := range k.procs[goos] {
				if procRunning(procs, name) {
					found, running = true, true
				}
			}
		}
		if !found {
			continue
		}
		seen[k.id] = len(out)
		out = append(out, protocol.SecurityProduct{ID: k.id, Name: k.name, Running: running,
			Exclusions: protocol.ExclusionsUnknown})
	}
	if goos == "windows" && p.SecurityCenter != nil {
		for _, sc := range p.SecurityCenter(ctx) {
			id := matchKnown(sc.Name)
			if i, ok := seen[id]; ok {
				out[i].Running = out[i].Running || sc.On
				continue
			}
			if id == "" {
				id = "other"
			}
			out = append(out, protocol.SecurityProduct{ID: id, Name: clip(sc.Name, 100), Running: sc.On,
				Exclusions: protocol.ExclusionsUnknown})
			if id != "other" {
				seen[id] = len(out) - 1
			}
		}
	}
	if i, ok := seen["defender"]; ok && goos == "windows" && out[i].Running && p.Defender != nil {
		st, err := p.Defender(ctx)
		if err == nil {
			out[i].Exclusions, out[i].Missing = CheckDefender(st, required)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out
}

// procRunning matches a daemon name against running process names. Linux
// truncates a process's name to 15 characters in /proc, so the comparison
// does too.
func procRunning(procs map[string]bool, name string) bool {
	if procs[name] {
		return true
	}
	if len(name) > 15 && procs[name[:15]] {
		return true
	}
	return false
}

func matchKnown(display string) string {
	d := strings.ToLower(display)
	for _, k := range known {
		for _, m := range k.match {
			if strings.Contains(d, m) {
				return k.id
			}
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// CheckDefender says whether Defender excludes every required folder. A
// passive Defender (another antivirus is primary) does not scan in real
// time, so its exclusions do not matter and are reported as unknown, as are
// exclusions Defender hid from this process.
func CheckDefender(st DefenderState, required []string) (string, []string) {
	if st.Hidden {
		return protocol.ExclusionsUnknown, nil
	}
	if st.Mode != "" && !strings.EqualFold(st.Mode, "Normal") {
		return protocol.ExclusionsUnknown, nil
	}
	var missing []string
	for _, r := range required {
		if r == "" {
			continue
		}
		ok := slices.ContainsFunc(st.ExclusionPath, func(e string) bool { return Covers(e, r) })
		if !ok {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		return protocol.ExclusionsMissing, missing
	}
	return protocol.ExclusionsOK, nil
}

// Covers reports whether a Defender path exclusion covers folder: the same
// folder, a parent of it, or a pattern with * segments that matches it or a
// parent. Windows paths, compared without case.
func Covers(excl, folder string) bool {
	norm := func(s string) []string {
		s = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "/", `\`)))
		s = strings.TrimRight(s, `\`)
		return strings.Split(s, `\`)
	}
	e, f := norm(excl), norm(folder)
	if len(e) == 0 || e[0] == "" || len(e) > len(f) {
		return false
	}
	for i := range e {
		ok, err := filepath.Match(e[i], f[i])
		if e[i] != f[i] && (err != nil || !ok) {
			return false
		}
	}
	return true
}

// ParseDefender reads the JSON the Windows probe's PowerShell prints.
func ParseDefender(raw []byte) (DefenderState, error) {
	var v struct {
		ExclusionPath    any    `json:"ExclusionPath"`
		ExclusionProcess any    `json:"ExclusionProcess"`
		Mode             string `json:"Mode"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return DefenderState{}, err
	}
	st := DefenderState{ExclusionPath: strList(v.ExclusionPath), ExclusionProcess: strList(v.ExclusionProcess), Mode: v.Mode}
	for _, p := range append(slices.Clone(st.ExclusionPath), st.ExclusionProcess...) {
		if strings.HasPrefix(p, "N/A") {
			st.Hidden = true
		}
	}
	return st, nil
}

// strList reads PowerShell's JSON for a string list: null, one string, or
// an array.
func strList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ParseSecurityCenter reads Get-CimInstance AntiVirusProduct as JSON (one
// object or an array). productState is 0xAABBCC; BB is the real-time state,
// 0x10 or 0x11 on, 0x00 or 0x01 off.
func ParseSecurityCenter(raw []byte) []SecurityCenterProduct {
	type row struct {
		DisplayName  string `json:"displayName"`
		ProductState int64  `json:"productState"`
	}
	var rows []row
	if err := json.Unmarshal(raw, &rows); err != nil {
		var one row
		if json.Unmarshal(raw, &one) != nil {
			return nil
		}
		rows = []row{one}
	}
	var out []SecurityCenterProduct
	for _, r := range rows {
		if strings.TrimSpace(r.DisplayName) == "" {
			continue
		}
		out = append(out, SecurityCenterProduct{Name: strings.TrimSpace(r.DisplayName), On: (r.ProductState>>12)&0xf == 1})
	}
	return out
}

// Cache keeps the last result: the Windows probes start PowerShell, so they
// run every few hours, not on every heartbeat.
type Cache struct {
	mu       sync.Mutex
	products []protocol.SecurityProduct
	done     bool
}

// Set stores a result.
func (c *Cache) Set(p []protocol.SecurityProduct) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.products, c.done = slices.Clone(p), true
	if c.products == nil {
		c.products = []protocol.SecurityProduct{}
	}
}

// Products is the last result: nil until the first look, so the heartbeat
// leaves the server's record alone until there is something to say.
func (c *Cache) Products() []protocol.SecurityProduct {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.done {
		return nil
	}
	return slices.Clone(c.products)
}

// Every is how often the agent looks again.
const Every = 6 * time.Hour
