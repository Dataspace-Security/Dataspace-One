package agent

import (
	"encoding/json"
	"regexp"
	"strings"
)

// The operating system vendor's own update channels, reported like the Linux
// repositories' (repo_update items): what Windows Update or Apple's
// softwareupdate already knows the machine is missing, read from the local
// result of the last scan -- no search on the network, nothing downloaded or
// installed. An operator sees which OS updates the fleet lacks and brings
// the packages in through the signed catalogue as before.
//
// Package (ID) is the update's title and Candidate (Version) its KB number
// on Windows or its version on macOS, which is how an administrator looks
// them up.

// Source names in the inventory, shown as the "manager" in the console.
const (
	sourceWindowsUpdate  = "windows_update"
	sourceSoftwareUpdate = "softwareupdate"
)

// wuSearchScript asks the Windows Update Agent for applicable updates that
// are not installed, from its local cache (Online = $false: no network). An
// air-gapped machine that has never scanned reports none.
const wuSearchScript = `
$s = New-Object -ComObject Microsoft.Update.Session
$q = $s.CreateUpdateSearcher()
$q.Online = $false
$r = $q.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$o = @(foreach ($u in $r.Updates) {
  [pscustomobject]@{ title = [string]$u.Title; kbs = @($u.KBArticleIDs | ForEach-Object { [string]$_ }); id = [string]$u.Identity.UpdateID }
})
ConvertTo-Json -InputObject $o -Compress -Depth 3
`

type wuUpdate struct {
	Title string   `json:"title"`
	KBs   []string `json:"kbs"`
	ID    string   `json:"id"`
}

// parseWUSearch reads wuSearchScript's JSON. An update with no KB article
// (a Defender definition, a driver) is named by its update id.
func parseWUSearch(out []byte) []repoUpdate {
	var ups []wuUpdate
	if err := json.Unmarshal(out, &ups); err != nil {
		// A single object, from a PowerShell that unwraps one-item arrays.
		var one wuUpdate
		if json.Unmarshal(out, &one) != nil || one.Title == "" {
			return nil
		}
		ups = []wuUpdate{one}
	}
	res := make([]repoUpdate, 0, len(ups))
	for _, u := range ups {
		title := strings.TrimSpace(u.Title)
		if title == "" {
			continue
		}
		version := u.ID
		if len(u.KBs) > 0 && strings.TrimSpace(u.KBs[0]) != "" {
			version = "KB" + strings.TrimPrefix(strings.TrimSpace(u.KBs[0]), "KB")
		}
		if version == "" {
			continue
		}
		// The update id travels too: it is what a native Windows Update
		// package installs (native.go).
		res = append(res, repoUpdate{title, version, strings.ToLower(strings.TrimSpace(u.ID))})
	}
	return res
}

// softwareUpdateArgs list what softwareupdate found at its last scan, without
// scanning again (--no-scan: no network).
var softwareUpdateArgs = []string{"--list", "--no-scan"}

var suTitle = regexp.MustCompile(`^\s*Title:\s*(.+?),\s*Version:\s*([^,]+),`)

// parseSoftwareUpdateList reads `softwareupdate --list` output:
//
//   - Label: macOS Sonoma 14.5-23F79
//     Title: macOS Sonoma 14.5, Version: 14.5, Size: 3612385K, Recommended: YES, Action: restart,
func parseSoftwareUpdateList(out string) []repoUpdate {
	var res []repoUpdate
	for _, line := range strings.Split(out, "\n") {
		if m := suTitle.FindStringSubmatch(line); m != nil {
			res = append(res, repoUpdate{name: strings.TrimSpace(m[1]), version: strings.TrimSpace(m[2])})
		}
	}
	return res
}
