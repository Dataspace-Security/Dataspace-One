package containers

import (
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Severities, lowest first. "unknown" is a CVE with no imported CVSS score;
// it ranks below low for counting and is never treated as "none".
var severityRank = map[string]int{"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// SeverityRank orders severities; an unrecognised one ranks as unknown.
func SeverityRank(s string) int { return severityRank[s] }

// ValidSeverity reports whether s names a severity.
func ValidSeverity(s string) bool { _, ok := severityRank[s]; return ok }

// SeverityOf maps a CVSS base score to its qualitative rating (CVSS v3).
func SeverityOf(cvss *float64) string {
	switch {
	case cvss == nil:
		return "unknown"
	case *cvss >= 9:
		return "critical"
	case *cvss >= 7:
		return "high"
	case *cvss >= 4:
		return "medium"
	case *cvss > 0:
		return "low"
	}
	return "unknown"
}

// Finding is one CVE matched to a package in an image.
type Finding struct {
	Package   string   `json:"package"`
	Ecosystem string   `json:"ecosystem"`
	Version   string   `json:"version"`
	CVE       string   `json:"cve"`
	Title     string   `json:"title"`
	CVSS      *float64 `json:"cvss,omitempty"`
	Severity  string   `json:"severity"`
	KEV       bool     `json:"kev"`
}

// Intel is the vulnerability data the workspace already holds: its imported
// catalogue (product, exact version, CVE), the CVSS scores it imported and
// the CISA KEV list.
type Intel struct {
	Records []protocol.VulnRecord
	CVSS    map[string]float64
	KEV     map[string]bool
}

// Match finds the catalogue records that name a package and its exact
// version, the same rule the agent applies to software on an endpoint (no
// range guessing). A record's product matches a package by its name, by
// "<ecosystem>:<name>" or by its source package name.
func Match(pkgs []Package, intel Intel) []Finding {
	type key struct{ product, version string }
	byKey := map[key][]protocol.VulnRecord{}
	for _, r := range intel.Records {
		k := key{strings.ToLower(strings.TrimSpace(r.Product)), strings.TrimSpace(r.Version)}
		if k.product == "" || k.version == "" || r.CVE == "" {
			continue
		}
		byKey[k] = append(byKey[k], r)
	}
	seen := map[string]bool{}
	var out []Finding
	for _, p := range pkgs {
		names := []string{strings.ToLower(p.Name), strings.ToLower(p.Ecosystem + ":" + p.Name)}
		if p.Source != "" && !strings.EqualFold(p.Source, p.Name) {
			names = append(names, strings.ToLower(p.Source))
		}
		for _, n := range names {
			for _, r := range byKey[key{n, p.Version}] {
				cve := strings.ToUpper(strings.TrimSpace(r.CVE))
				id := p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version + "\x00" + cve
				if seen[id] {
					continue
				}
				seen[id] = true
				f := Finding{Package: p.Name, Ecosystem: p.Ecosystem, Version: p.Version, CVE: cve,
					Title: strings.TrimSpace(r.Title), KEV: intel.KEV[cve]}
				if s, ok := intel.CVSS[cve]; ok {
					s := s
					f.CVSS = &s
				}
				f.Severity = SeverityOf(f.CVSS)
				out = append(out, f)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		if a, b := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity); a != b {
			return a > b
		}
		if out[i].CVE != out[j].CVE {
			return out[i].CVE < out[j].CVE
		}
		return out[i].Package < out[j].Package
	})
	return out
}

// Summary counts findings by severity.
type Summary struct {
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	Unknown  int    `json:"unknown"`
	KEV      int    `json:"kev"`
	Worst    string `json:"worst,omitempty"`
}

// Total is every finding counted.
func (s Summary) Total() int { return s.Critical + s.High + s.Medium + s.Low + s.Unknown }

// Summarize counts distinct CVEs by severity.
func Summarize(fs []Finding) Summary {
	var s Summary
	seen := map[string]bool{}
	for _, f := range fs {
		if seen[f.CVE] {
			continue
		}
		seen[f.CVE] = true
		switch f.Severity {
		case "critical":
			s.Critical++
		case "high":
			s.High++
		case "medium":
			s.Medium++
		case "low":
			s.Low++
		default:
			s.Unknown++
		}
		if f.KEV {
			s.KEV++
		}
		if s.Worst == "" || SeverityRank(f.Severity) > SeverityRank(s.Worst) {
			s.Worst = f.Severity
		}
	}
	return s
}

// InventoryImage is one image as the recommendation reads it.
type InventoryImage struct {
	Ref      string     `json:"ref"` // registry host/repository
	Digest   string     `json:"digest"`
	Tags     []string   `json:"tags"`
	Created  *time.Time `json:"created,omitempty"`
	BaseName string     `json:"base_name,omitempty"`
	Summary  Summary    `json:"summary"`
	Scanned  bool       `json:"scanned"`
}

// Recommendation suggests a different base image (or a newer tag of the
// same image) with fewer findings.
type Recommendation struct {
	Image   string `json:"image"`   // ref@digest advised about
	Current string `json:"current"` // the base (or tag) it is on now
	Suggest string `json:"suggest"` // ref:tag to move to
	Reason  string `json:"reason"`
	// Fewer is how many fewer distinct CVEs the suggestion carries.
	Fewer int `json:"fewer"`
}

// Recommend finds, for each scanned image with findings, a newer tag of the
// same base repository (from the image's base-name annotation) with fewer
// findings; with no base recorded, a newer tag of the image's own
// repository. Only inventoried, scanned images are compared: a suggestion is
// something this workspace has evidence for, not a guess about a registry.
func Recommend(images []InventoryImage) []Recommendation {
	byRef := map[string][]InventoryImage{}
	for _, im := range images {
		if im.Scanned {
			byRef[im.Ref] = append(byRef[im.Ref], im)
		}
	}
	var out []Recommendation
	for _, im := range images {
		if !im.Scanned || im.Summary.Total() == 0 {
			continue
		}
		baseRef, baseTag := im.Ref, ""
		current := im
		kind := "a newer tag of this image"
		if im.BaseName != "" {
			r, t := SplitRef(im.BaseName)
			if r != "" {
				baseRef, baseTag, kind = r, t, "a newer tag of the same base image"
				current = InventoryImage{}
				for _, b := range byRef[baseRef] {
					if hasTag(b.Tags, baseTag) {
						current = b
					}
				}
				if current.Digest == "" {
					// The base itself was not scanned: compare with the image.
					current = im
				}
			}
		}
		var best *InventoryImage
		for i := range byRef[baseRef] {
			c := &byRef[baseRef][i]
			if c.Digest == current.Digest || len(c.Tags) == 0 || c.Created == nil || current.Created == nil ||
				!c.Created.After(*current.Created) || c.Summary.Total() >= current.Summary.Total() {
				continue
			}
			if best == nil || c.Summary.Total() < best.Summary.Total() ||
				(c.Summary.Total() == best.Summary.Total() && c.Created.After(*best.Created)) {
				best = c
			}
		}
		if best == nil {
			continue
		}
		cur := baseRef
		if baseTag != "" {
			cur += ":" + baseTag
		} else if len(current.Tags) > 0 {
			cur += ":" + current.Tags[0]
		}
		out = append(out, Recommendation{
			Image: im.Ref + "@" + im.Digest, Current: cur, Suggest: baseRef + ":" + newestTag(best.Tags),
			Reason: kind + " has fewer known vulnerabilities", Fewer: current.Summary.Total() - best.Summary.Total(),
		})
	}
	return out
}

func hasTag(tags []string, t string) bool {
	for _, x := range tags {
		if x == t {
			return true
		}
	}
	return false
}

// newestTag prefers a tag that is not "latest", so the advice pins a version.
func newestTag(tags []string) string {
	for _, t := range tags {
		if t != "latest" {
			return t
		}
	}
	return tags[0]
}

// SplitRef splits "host/repo:tag" or "host/repo@sha256:..." into the
// repository reference (host/repo, Docker Hub names normalised to
// docker.io/library/x) and the tag or digest. "" for something unreadable.
func SplitRef(s string) (ref, tagOrDigest string) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", ""
	}
	if i := strings.Index(s, "@"); i >= 0 {
		ref, tagOrDigest = s[:i], s[i+1:]
		if j := strings.LastIndex(ref, ":"); j > strings.LastIndex(ref, "/") {
			ref = ref[:j] // name:tag@digest: the digest wins
		}
	} else {
		ref, tagOrDigest = s, "latest"
		if j := strings.LastIndex(s, ":"); j > strings.LastIndex(s, "/") {
			ref, tagOrDigest = s[:j], s[j+1:]
		}
	}
	first, rest, ok := strings.Cut(ref, "/")
	switch {
	case !ok:
		ref = "docker.io/library/" + ref
	case !strings.ContainsAny(first, ".:") && first != "localhost":
		ref = "docker.io/" + ref
	case first == "index.docker.io" || first == "registry-1.docker.io":
		ref = "docker.io/" + rest
	}
	if strings.HasPrefix(ref, "docker.io/") && !strings.Contains(strings.TrimPrefix(ref, "docker.io/"), "/") {
		ref = "docker.io/library/" + strings.TrimPrefix(ref, "docker.io/")
	}
	return strings.ToLower(ref), tagOrDigest
}
