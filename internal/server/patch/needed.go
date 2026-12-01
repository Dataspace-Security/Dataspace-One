package patch

import (
	"context"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// NeededPackage is one approved package that an endpoint is missing.
type NeededPackage struct {
	PackageID string `json:"package_id"`
	Title     string `json:"title"`
	Vendor    string `json:"vendor"`
	Version   string `json:"version"`
	KB        string `json:"kb"`
	Severity  string `json:"severity"`
	Kind      string `json:"kind"`
	// Reason is why the endpoint needs this package.
	Reason       string `json:"reason"`
	SupersededBy string `json:"superseded_by,omitempty"`
	// Importable is "yes", "no", or "unknown" for Library-backed imports.
	Importable   string `json:"importable,omitempty"`
	ImportReason string `json:"import_reason,omitempty"`
}

// NeededEndpoint is one endpoint's entry in the gap report.
type NeededEndpoint struct {
	EndpointID   string   `json:"endpoint_id"`
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	OSVersion    string   `json:"os_version"`
	Build        int      `json:"build"`
	Arch         string   `json:"arch"`
	Groups       []string `json:"groups"`
	Site         string   `json:"site"`
	AgentVersion string   `json:"agent_version"`
	// InventoryAt is when the endpoint last reported its software inventory;
	// empty when it never has. A gap on such an endpoint is "cannot confirm",
	// not "confirmed missing", and each package says so in its reason.
	InventoryAt string          `json:"inventory_at"`
	Packages    []NeededPackage `json:"packages"`
}

// NeededReport is the full needed-patches report.
type NeededReport struct {
	Endpoints []NeededEndpoint `json:"endpoints"`
	// ApprovedPkgs is the catalogue of approved packages, most severe first.
	ApprovedPkgs []NeededPackage `json:"approved_packages"`
	// TotalEndpoints counts live endpoints: a retired one is out of patch scope
	// and neither needs nor has patches, so it is not in either figure.
	TotalEndpoints int `json:"total_endpoints"`
	// TotalNeeded is how many of them are missing at least one approved patch.
	TotalNeeded   int `json:"total_needed"`
	TotalApproved int `json:"total_approved_packages"`
	// InventoryUnreported is how many live endpoints have never reported an
	// inventory, so nothing can be said about them either way.
	InventoryUnreported int `json:"inventory_unreported"`
}

// NeededReport builds a per-endpoint, per-approved-package gap report:
// for every approved package and every non-retired endpoint that matches its
// applicability, it checks whether the endpoint already shows the patch (or a
// superseding one) in its inventory.
func (s *Service) NeededReport(ctx context.Context, tenantID uuid.UUID) (NeededReport, error) {
	var rep NeededReport
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		eps, err := listEndpoints(ctx, tx)
		if err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `select `+packageCols+` from patch_packages where state = 'approved' order by severity, title`)
		if err != nil {
			return err
		}
		var pkgs []Package
		for rows.Next() {
			p, err := scanPackage(rows)
			if err != nil {
				rows.Close()
				return err
			}
			pkgs = append(pkgs, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		byUpper := buildSupersessionMap(pkgs)

		// Load Library importability hints keyed by lower-case winget_id (G-40).
		type libHint struct {
			importable string
			reason     string
		}
		libHints := map[string]libHint{}
		if lrows, lerr := tx.Query(ctx, `select lower(winget_id), importable, import_reason from patch_library order by resolved_at desc`); lerr == nil {
			for lrows.Next() {
				var wid, imp, reason string
				if lrows.Scan(&wid, &imp, &reason) == nil && wid != "" {
					if _, seen := libHints[wid]; !seen {
						libHints[wid] = libHint{importable: imp, reason: reason}
					}
				}
			}
			lrows.Close()
		}
		lookupImportHint := func(p Package) (string, string) {
			if h, ok := libHints[strings.ToLower(p.PackageID)]; ok {
				return h.importable, h.reason
			}
			if p.PackageName != "" {
				if h, ok := libHints[strings.ToLower(p.PackageName)]; ok {
					return h.importable, h.reason
				}
			}
			if p.KB != "" {
				return "yes", ""
			}
			return "unknown", "no resolved winget installer in library"
		}

		approvedPkgs := make([]NeededPackage, len(pkgs))
		for i, p := range pkgs {
			imp, impReason := lookupImportHint(p)
			approvedPkgs[i] = NeededPackage{
				PackageID:    p.PackageID,
				Title:        p.Title,
				Vendor:       p.Vendor,
				Version:      p.Version,
				KB:           p.KB,
				Severity:     p.Severity,
				Kind:         p.Kind,
				Importable:   imp,
				ImportReason: impReason,
			}
		}

		sort.SliceStable(approvedPkgs, func(i, j int) bool {
			return severityRank(approvedPkgs[i].Severity) < severityRank(approvedPkgs[j].Severity)
		})

		// Never nil: an empty report is "needed": [], not null.
		endpoints := []NeededEndpoint{}
		var neededTotal, live, unreported int

		for _, e := range eps {
			if e.RetiredAt != "" {
				continue
			}
			live++
			if e.InventoryAt == "" {
				unreported++
			}

			needs := []NeededPackage{}
			osF := osFacts(e.OSVersion, e.Build)

			for _, p := range pkgs {
				ok, why := applicable(p, e)
				if !ok {
					continue
				}
				// Already installed or superseded?
				if present, _, _ := presentOn(e.Inventory, osF, p, nil); present {
					continue
				}
				if p.KB != "" && hasSuperseder(e.Inventory, strings.ToUpper(p.KB), byUpper) {
					continue
				}
				switch {
				case e.InventoryAt == "":
					why = "no inventory reported yet, so this cannot be confirmed"
				case why == "":
					why = "not installed"
				}
				imp, impReason := lookupImportHint(p)
				needs = append(needs, NeededPackage{
					PackageID:    p.PackageID,
					Title:        p.Title,
					Vendor:       p.Vendor,
					Version:      p.Version,
					KB:           p.KB,
					Severity:     p.Severity,
					Kind:         p.Kind,
					Reason:       why,
					SupersededBy: findSuperseder(p.KB, byUpper),
					Importable:   imp,
					ImportReason: impReason,
				})
			}

			if len(needs) > 0 {
				sort.Slice(needs, func(i, j int) bool {
					return severityRank(needs[i].Severity) < severityRank(needs[j].Severity)
				})
				endpoints = append(endpoints, NeededEndpoint{
					EndpointID:   e.EndpointID,
					Hostname:     e.Hostname,
					OS:           e.OS,
					OSVersion:    e.OSVersion,
					Build:        e.Build,
					Arch:         e.Arch,
					Groups:       e.Groups,
					Site:         e.Site,
					AgentVersion: e.AgentVersion,
					InventoryAt:  e.InventoryAt,
					Packages:     needs,
				})
				neededTotal++
			}
		}

		sort.Slice(endpoints, func(i, j int) bool {
			if endpoints[i].Hostname != endpoints[j].Hostname {
				return endpoints[i].Hostname < endpoints[j].Hostname
			}
			return endpoints[i].EndpointID < endpoints[j].EndpointID
		})

		rep = NeededReport{
			Endpoints:           endpoints,
			ApprovedPkgs:        approvedPkgs,
			TotalEndpoints:      live,
			TotalNeeded:         neededTotal,
			TotalApproved:       len(pkgs),
			InventoryUnreported: unreported,
		}
		return nil
	})
	return rep, err
}

// buildSupersessionMap returns upper-KB -> list of KBs that supersede it.
func buildSupersessionMap(pkgs []Package) map[string][]string {
	byUpper := map[string][]string{}
	for _, p := range pkgs {
		if p.KB == "" {
			continue
		}
		upper := strings.ToUpper(p.KB)
		for _, s := range p.Supersedes {
			byUpper[strings.ToUpper(s)] = append(byUpper[strings.ToUpper(s)], upper)
		}
	}
	return byUpper
}

// hasSuperseder reports whether inventory already contains a KB that supersedes
// want. It walks the supersession chain transitively.
func hasSuperseder(inv []InventoryItem, wantUpper string, byUpper map[string][]string) bool {
	seen := map[string]bool{}
	queue := []string{wantUpper}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, sup := range byUpper[cur] {
			if seen[sup] {
				continue
			}
			seen[sup] = true
			for _, it := range inv {
				if it.Kind == "kb" && strings.ToUpper(it.ID) == sup {
					return true
				}
			}
			queue = append(queue, sup)
		}
	}
	return false
}

// findSuperseder returns a direct superseder of kb for display, or "".
func findSuperseder(kb string, byUpper map[string][]string) string {
	if kb == "" {
		return ""
	}
	supers := byUpper[strings.ToUpper(kb)]
	if len(supers) == 0 {
		return ""
	}
	return supers[0]
}

// severityRank orders severity strings so critical sorts first.
func severityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 0
	case "important":
		return 1
	case "moderate":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}
