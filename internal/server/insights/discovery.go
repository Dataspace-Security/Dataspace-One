package insights

import (
	"math"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Data-at-rest exposure (PRD Part H, P3 item 4).
//
// A finding's exposure is sensitivity x accessibility x external sharing,
// each a factor from 0 to 1, times 100:
//
//	sensitivity   highly restricted 1.0, restricted 0.8, confidential 0.5,
//	              internal 0.2, anything else 0.1; an exact-match hit on the
//	              workspace's own records lifts it to at least 0.9
//	accessibility where the file sits: on an internet-facing device 1.0; in a
//	              shared or public folder 0.8; in Downloads, Desktop or a temp
//	              folder 0.6; anywhere else on an endpoint 0.4; a cloud
//	              connector's finding is as accessible as its sharing (below)
//	              says, so it takes 0.7 here
//	sharing       public 1.0, external 0.8, internal 0.4, private 0.2 (from the
//	              provider's sharing metadata); an endpoint file inside a
//	              folder a sync client uploads (OneDrive, Dropbox, Google
//	              Drive, iCloud, Box) 0.7; any other endpoint file 0.3
//
// A product rather than a sum because each factor can make the others moot:
// a highly restricted file nobody can reach is not an exposure, and a public
// link to a lunch menu is not one either.
//
// Hygiene flags ride along: stale (not modified for a year), duplicate (the
// same bytes found at another path or on another device), and orphaned (the
// file's owner is not in the workspace's directory, or is on its leavers
// list). Orphaned is only said when there is a directory to look in; with
// none the owner is "not checked", never "orphaned".

// StaleAfter is how long unmodified data is stale.
const StaleAfter = 365 * 24 * time.Hour

// ExposureRow is one finding with its exposure and hygiene.
type ExposureRow struct {
	store.ExposureFinding
	Score        int           `json:"score"`
	Contributors []Contributor `json:"contributors"`
	Stale        bool          `json:"stale"`
	Duplicates   int           `json:"duplicates"`
	// OwnerStatus is "in_directory", "orphaned", "leaver", "system",
	// "unknown" (no owner recorded) or "not_checked" (no directory).
	OwnerStatus string `json:"owner_status"`
}

// ExposureSummary is the page's headline counts.
type ExposureSummary struct {
	Findings      int  `json:"findings"`
	HighExposure  int  `json:"high_exposure"` // score 50 or more
	Stale         int  `json:"stale"`
	Duplicated    int  `json:"duplicated"`
	Orphaned      int  `json:"orphaned"`
	DirectoryUsed bool `json:"directory_used"`
}

func sensitivity(label string, datasets int) (float64, string) {
	v, why := 0.1, "unlabelled or public"
	switch strings.ToUpper(label) {
	case "HIGHLY_RESTRICTED":
		v, why = 1.0, "highly restricted"
	case "RESTRICTED":
		v, why = 0.8, "restricted"
	case "CONFIDENTIAL":
		v, why = 0.5, "confidential"
	case "INTERNAL":
		v, why = 0.2, "internal"
	}
	if datasets > 0 && v < 0.9 {
		v, why = 0.9, why+"; matches the workspace's own records"
	}
	return v, why
}

var (
	sharedMarkers = []string{`\users\public\`, "/users/shared/", "/shared/", `\shared\`, "/public/", `\public\`, "/srv/", `\\`}
	looseMarkers  = []string{"/downloads/", `\downloads\`, "/desktop/", `\desktop\`, "/tmp/", `\temp\`, "/var/tmp/"}
	syncMarkers   = []string{"onedrive", "dropbox", "google drive", "googledrive", "icloud", "/box/", `\box\`, "box sync"}
)

func hasAny(p string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

func accessibility(f store.ExposureFinding) (float64, string) {
	if f.Source == "connector" {
		return 0.7, "in a cloud service"
	}
	p := strings.ToLower(f.Path)
	switch {
	case f.InternetFacing:
		return 1.0, "on an internet-facing device"
	case hasAny(p, sharedMarkers):
		return 0.8, "in a shared or public folder"
	case hasAny(p, looseMarkers):
		return 0.6, "in Downloads, Desktop or a temporary folder"
	}
	return 0.4, "in a user's own folders on an endpoint"
}

func sharing(f store.ExposureFinding) (float64, string) {
	switch f.Exposure {
	case "public":
		return 1.0, "shared publicly"
	case "external":
		return 0.8, "shared outside the organisation"
	case "internal":
		return 0.4, "shared inside the organisation"
	case "private":
		return 0.2, "private"
	}
	if f.Source != "connector" && hasAny(strings.ToLower(f.Path), syncMarkers) {
		return 0.7, "in a folder a sync client uploads"
	}
	return 0.3, "not shared that the product can see"
}

// ExposureScore scores one finding.
func ExposureScore(f store.ExposureFinding) (int, []Contributor) {
	s, sw := sensitivity(f.Label, f.Datasets)
	a, aw := accessibility(f)
	e, ew := sharing(f)
	score := int(math.Round(100 * s * a * e))
	return score, []Contributor{
		{Name: "sensitivity", Value: s, Detail: sw},
		{Name: "accessibility", Value: a, Detail: aw},
		{Name: "external sharing", Value: e, Detail: ew},
	}
}

// systemOwners are accounts that own files without being people.
var systemOwners = map[string]bool{
	"root": true, "system": true, "administrators": true, "trustedinstaller": true,
	"nt authority\\system": true, "builtin\\administrators": true, "nt service\\trustedinstaller": true,
	"daemon": true, "nobody": true, "_unknown": true, "wheel": true, "admin": true,
}

// accountName reduces an owner (DOMAIN\name, name@domain, or name) to the
// lower-case account name.
func accountName(owner string) string {
	o := strings.ToLower(strings.TrimSpace(owner))
	if i := strings.LastIndex(o, `\`); i >= 0 {
		o = o[i+1:]
	}
	if i := strings.Index(o, "@"); i >= 0 {
		o = o[:i]
	}
	return o
}

// ownerStatus classifies a finding's owner against the directory.
func ownerStatus(owner string, known, leavers map[string]bool, haveDirectory bool) string {
	o := strings.ToLower(strings.TrimSpace(owner))
	if o == "" {
		return "unknown"
	}
	if systemOwners[o] || systemOwners[accountName(o)] {
		return "system"
	}
	if strings.Trim(o, "0123456789") == "" {
		return "unknown" // a bare uid the device had no name for
	}
	name := accountName(o)
	if leavers[name] || leavers[o] {
		return "leaver"
	}
	if !haveDirectory {
		return "not_checked"
	}
	if known[name] || known[o] {
		return "in_directory"
	}
	return "orphaned"
}

// AnalyseExposure scores every finding and flags its hygiene, highest
// exposure first.
func AnalyseExposure(findings []store.ExposureFinding, dir store.Directory, now time.Time) ([]ExposureRow, ExposureSummary) {
	known, leavers := map[string]bool{}, map[string]bool{}
	for _, a := range dir.Addresses {
		a = strings.ToLower(a)
		known[a] = true
		known[accountName(a)] = true
	}
	for _, a := range dir.Leavers {
		a = strings.ToLower(a)
		leavers[a] = true
		leavers[accountName(a)] = true
	}
	haveDir := len(dir.Addresses) > 0
	copies := map[string]int{}
	for _, f := range findings {
		// A truncated file's hash covers only what was read; two different
		// large files can share their first 8 MB.
		if f.SHA256 != "" && !f.Truncated {
			copies[f.SHA256]++
		}
	}
	sum := ExposureSummary{Findings: len(findings), DirectoryUsed: haveDir}
	rows := make([]ExposureRow, 0, len(findings))
	for _, f := range findings {
		score, contrib := ExposureScore(f)
		r := ExposureRow{ExposureFinding: f, Score: score, Contributors: contrib}
		if f.ModifiedAt != nil && now.Sub(*f.ModifiedAt) > StaleAfter {
			r.Stale = true
			sum.Stale++
		}
		if f.SHA256 != "" && !f.Truncated && copies[f.SHA256] > 1 {
			r.Duplicates = copies[f.SHA256] - 1
			sum.Duplicated++
		}
		if f.Source == "connector" {
			r.OwnerStatus = "not_checked"
			if f.Owner == "" {
				r.OwnerStatus = "unknown"
			}
		} else {
			r.OwnerStatus = ownerStatus(f.Owner, known, leavers, haveDir)
		}
		if r.OwnerStatus == "orphaned" || r.OwnerStatus == "leaver" {
			sum.Orphaned++
		}
		if score >= 50 {
			sum.HighExposure++
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Score != rows[j].Score {
			return rows[i].Score > rows[j].Score
		}
		return rows[i].Path < rows[j].Path
	})
	return rows, sum
}

// DescribeOwner is the console's sentence for an owner status.
func DescribeOwner(status string) string {
	switch status {
	case "orphaned":
		return "owner not in the directory"
	case "leaver":
		return "owner is on the leavers list"
	case "in_directory":
		return "owner in the directory"
	case "system":
		return "owned by a system account"
	case "not_checked":
		return "no directory to check the owner against"
	}
	return "owner not recorded"
}
