package infrapatch

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Asset is one piece of infrastructure with a version: an engine on a
// server, a CPU's microcode, an ESXi host, a firewall.
type Asset struct {
	Category string `json:"category"`
	Product  string `json:"product"`
	// DeviceID is the server's device (agent-reported assets); TargetID the
	// registered network device or hypervisor manager (vendor-read assets).
	DeviceID string `json:"device_id,omitempty"`
	TargetID string `json:"target_id,omitempty"`
	Host     string `json:"host"`
	// Instance tells two of a kind on one host apart: a SQL Server
	// instance, a PostgreSQL major's binary, an ESXi host under a vCenter.
	Instance string `json:"instance,omitempty"`
	// Platform is the CPU signature for microcode.
	Platform string `json:"platform,omitempty"`
	Version  string `json:"version"`
	// Source: agent (the product's own version), package (the OS package
	// it came in), vendor_api (read from the vendor).
	Source string `json:"source"`
	// Package is the microcode package and version, for a microcode asset:
	// the OS-delivered update, which loads only after a restart.
	Package       string `json:"package,omitempty"`
	RebootPending bool   `json:"reboot_pending,omitempty"`

	// From the advisory catalogue.
	Status   string    `json:"status"` // current | vulnerable | unknown
	FixedIn  string    `json:"fixed_in,omitempty"`
	CVEs     []string  `json:"cves,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// Finding is one advisory an asset is exposed to.
type Finding struct {
	AdvisoryID uuid.UUID `json:"advisory_id"`
	FixedIn    string    `json:"fixed_in"`
	CVEs       []string  `json:"cves"`
	Severity   string    `json:"severity"`
	Title      string    `json:"title"`
	URL        string    `json:"url"`
}

// invItem is the slice of a patch inventory item infrapatch reads.
type invItem struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// endpointRow is one patch endpoint.
type endpointRow struct {
	DeviceID string
	Host     string
	OS       string
	Reboot   bool
	Items    []invItem
}

// assetsFromEndpoint turns one server's inventory into assets. The
// product's own version wins over its package's: a PostgreSQL built from
// source has no package, and a package can lag a binary an operator
// replaced. A package is used only when the agent reported nothing for the
// product.
func assetsFromEndpoint(e endpointRow) []Asset {
	var out []Asset
	have := map[string]bool{}
	microPkg := ""
	add := func(a Asset) {
		a.DeviceID, a.Host = e.DeviceID, e.Host
		out = append(out, a)
		have[a.Product] = true
	}
	for _, it := range e.Items {
		switch it.Kind {
		case "infra_db", "infra_web", "hypervisor":
			p, ok := ProductByKey(it.ID)
			if !ok {
				continue
			}
			add(Asset{Category: p.Category, Product: p.Key, Instance: it.Name, Version: it.Version, Source: "agent"})
		case "microcode":
			add(Asset{Category: CatMicrocode, Product: "microcode", Platform: it.ID, Instance: it.Name, Version: it.Version, Source: "agent"})
		}
	}
	for _, it := range e.Items {
		if it.Kind != "pkg" {
			continue
		}
		p, ok := productForPackage(it.ID)
		if !ok {
			continue
		}
		if p.Key == "microcode" {
			if microPkg == "" || strings.Contains(it.ID, "ucode") || strings.Contains(it.ID, "microcode") {
				microPkg = it.ID + " " + it.Version
			}
			continue
		}
		if have[p.Key] {
			continue
		}
		add(Asset{Category: p.Category, Product: p.Key, Instance: it.ID, Version: upstreamVersion(it.Version), Source: "package"})
	}
	for i := range out {
		if out[i].Product == "microcode" {
			out[i].Package = microPkg
			out[i].RebootPending = e.Reboot
		}
	}
	return out
}

// evaluate fills an asset's status from the catalogue: vulnerable when any
// advisory affects it (FixedIn is the highest fix needed), current when
// the catalogue has entries for the product and none affects it, unknown
// when there is nothing to judge by.
func evaluate(a *Asset, advs []Advisory) {
	known := false
	rank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
	cves := map[string]bool{}
	for _, adv := range advs {
		if adv.Product != a.Product {
			continue
		}
		if adv.Product == "microcode" && adv.Platform != a.Platform {
			continue
		}
		known = true
		if !adv.Affects(a.Product, a.Platform, a.Version) {
			continue
		}
		a.Findings = append(a.Findings, Finding{AdvisoryID: adv.ID, FixedIn: adv.FixedIn, CVEs: adv.CVEs,
			Severity: adv.Severity, Title: adv.Title, URL: adv.URL})
		if a.FixedIn == "" || CompareVersions(adv.FixedIn, a.FixedIn) > 0 {
			a.FixedIn = adv.FixedIn
		}
		if rank[adv.Severity] > rank[a.Severity] {
			a.Severity = adv.Severity
		}
		for _, c := range adv.CVEs {
			cves[c] = true
		}
	}
	switch {
	case len(a.Findings) > 0:
		a.Status = "vulnerable"
	case known && a.Version != "":
		a.Status = "current"
	default:
		a.Status = "unknown"
	}
	for c := range cves {
		a.CVEs = append(a.CVEs, c)
	}
	sort.Strings(a.CVEs)
}

func loadEndpoints(ctx context.Context, tx pgx.Tx, deviceID string) ([]endpointRow, error) {
	rows, err := tx.Query(ctx, `
		select endpoint_id, hostname, os, reboot_pending, inventory from patch_endpoints
		where retired_at = '' and ($1 = '' or endpoint_id = $1)
		order by hostname`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []endpointRow
	for rows.Next() {
		var e endpointRow
		var reboot int
		var inv string
		if err := rows.Scan(&e.DeviceID, &e.Host, &e.OS, &reboot, &inv); err != nil {
			return nil, err
		}
		e.Reboot = reboot != 0
		var items []invItem
		if json.Unmarshal([]byte(inv), &items) == nil {
			for _, it := range items {
				switch it.Kind {
				case "infra_db", "infra_web", "hypervisor", "microcode", "pkg":
					e.Items = append(e.Items, it)
				}
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// assetsFromTarget turns a registered device's last read into assets.
func assetsFromTarget(t Target) []Asset {
	switch t.Kind {
	case KindVCenter:
		var hosts []HypervisorHost
		raw, _ := json.Marshal(t.Facts["hosts"])
		_ = json.Unmarshal(raw, &hosts)
		var out []Asset
		for _, h := range hosts {
			out = append(out, Asset{Category: CatHypervisor, Product: "esxi", TargetID: t.ID.String(), Host: h.Name,
				Instance: h.Cluster, Version: h.Version, Source: "vendor_api"})
		}
		return out
	case KindProxmox:
		var nodes []HypervisorHost
		raw, _ := json.Marshal(t.Facts["nodes"])
		_ = json.Unmarshal(raw, &nodes)
		var out []Asset
		for _, n := range nodes {
			out = append(out, Asset{Category: CatHypervisor, Product: "proxmox-ve", TargetID: t.ID.String(), Host: n.Name,
				Instance: t.Name, Version: n.Version, Source: "vendor_api"})
		}
		return out
	}
	return []Asset{{Category: CatNetwork, Product: productForKind(t.Kind), TargetID: t.ID.String(), Host: t.Name,
		Instance: t.Model, Version: t.Version, Source: "vendor_api"}}
}

// Inventory is every infrastructure asset of the tenant in one category
// ("" for all), evaluated against the catalogue.
func (s *Service) Inventory(ctx context.Context, tenantID uuid.UUID, category string) ([]Asset, error) {
	out := []Asset{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		advs, err := listAdvisoriesTx(ctx, tx, "")
		if err != nil {
			return err
		}
		eps, err := loadEndpoints(ctx, tx, "")
		if err != nil {
			return err
		}
		var all []Asset
		for _, e := range eps {
			all = append(all, assetsFromEndpoint(e)...)
		}
		targets, err := listTargetsTx(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range targets {
			all = append(all, assetsFromTarget(t)...)
		}
		for _, a := range all {
			if category != "" && a.Category != category {
				continue
			}
			evaluate(&a, advs)
			out = append(out, a)
		}
		return nil
	})
	return out, err
}

// CategorySummary is one page's headline numbers.
type CategorySummary struct {
	Category   string `json:"category"`
	Assets     int    `json:"assets"`
	Current    int    `json:"current"`
	Vulnerable int    `json:"vulnerable"`
	Unknown    int    `json:"unknown"`
	Critical   int    `json:"critical"`
	// ActiveChanges are changes approved, running or waiting.
	ActiveChanges int `json:"active_changes"`
}

// Summary is the compliance headline for every category.
func (s *Service) Summary(ctx context.Context, tenantID uuid.UUID) ([]CategorySummary, error) {
	assets, err := s.Inventory(ctx, tenantID, "")
	if err != nil {
		return nil, err
	}
	order := []string{CatDatabase, CatWeb, CatMicrocode, CatHypervisor, CatNetwork}
	by := map[string]*CategorySummary{}
	var out []CategorySummary
	for _, c := range order {
		out = append(out, CategorySummary{Category: c})
	}
	for i := range out {
		by[out[i].Category] = &out[i]
	}
	for _, a := range assets {
		c := by[a.Category]
		if c == nil {
			continue
		}
		c.Assets++
		switch a.Status {
		case "current":
			c.Current++
		case "vulnerable":
			c.Vulnerable++
			if a.Severity == "critical" {
				c.Critical++
			}
		default:
			c.Unknown++
		}
	}
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select category, count(*) from infra_changes
			where status in ('approved', 'running', 'waiting') group by category`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cat string
			var n int
			if err := rows.Scan(&cat, &n); err != nil {
				return err
			}
			if c := by[cat]; c != nil {
				c.ActiveChanges = n
			}
		}
		return rows.Err()
	})
	return out, err
}
