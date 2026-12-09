package patch

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Classifications a package can have, as the console filters them.
const (
	ClassSecurity      = "security"
	ClassCritical      = "critical"
	ClassFeature       = "feature"
	ClassDriver        = "driver"
	ClassThirdParty    = "third_party"
	ClassConfiguration = "configuration"
)

// ValidClassification reports whether c is a classification an operator may
// set ("" clears the setting back to the derived one).
func ValidClassification(c string) bool {
	switch c {
	case "", ClassSecurity, ClassCritical, ClassFeature, ClassDriver, ClassThirdParty:
		return true
	}
	return false
}

// appKinds are installers of an application rather than of the OS.
var appKinds = map[string]bool{"msi": true, "exe": true, "portable": true, "msix": true, "appx": true, "pkg": true}

// deriveClassification is what a package is when nobody said: a Windows KB is
// a security update (the catalogue only carries rated KBs), an application
// installer from anyone but Microsoft is third-party, and an OS package
// (deb, rpm) is a security update when the vendor rated it important or
// critical and a feature update otherwise. An operator setting always wins.
func deriveClassification(p Package) string {
	switch strings.ToLower(p.Kind) {
	case "driver", "firmware":
		return ClassDriver
	case "feature":
		return ClassFeature
	case "configuration":
		return ClassConfiguration
	}
	switch {
	case p.KB != "":
		return ClassSecurity
	case appKinds[strings.ToLower(p.Kind)] && !strings.EqualFold(strings.TrimSpace(p.Vendor), "microsoft"):
		return ClassThirdParty
	}
	switch strings.ToLower(p.Severity) {
	case "critical", "important":
		return ClassSecurity
	}
	return ClassFeature
}

var cveRe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

// NormalizeCVE upper-cases a CVE id and reports whether it is one.
func NormalizeCVE(s string) (string, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !cveRe.MatchString(s) || len(cveRe.FindString(s)) != len(s) {
		return "", false
	}
	return s, true
}

// cvesInText finds CVE ids a vendor wrote into a title.
func cvesInText(s string) []string {
	var out []string
	for _, m := range cveRe.FindAllString(s, -1) {
		out = append(out, strings.ToUpper(m))
	}
	return out
}

// packageCVEs maps each package to the CVEs it fixes: the ones its signed
// manifest names, the ones an operator recorded, and any named in its
// title, sorted and de-duplicated.
func packageCVEs(ctx context.Context, tx pgx.Tx, pkgs []Package) (map[string][]string, error) {
	set := map[string]map[string]bool{}
	add := func(pkg, cve string) {
		if set[pkg] == nil {
			set[pkg] = map[string]bool{}
		}
		set[pkg][cve] = true
	}
	rows, err := tx.Query(ctx, `select package_id, cve_id from patch_package_cves`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var pkg, cve string
		if err := rows.Scan(&pkg, &cve); err != nil {
			rows.Close()
			return nil, err
		}
		add(pkg, cve)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, p := range pkgs {
		for _, c := range cvesInText(p.Title) {
			add(p.PackageID, c)
		}
		// The CVEs the signed manifest names (schema 2).
		for _, c := range p.CVEs {
			add(p.PackageID, c)
		}
	}
	out := make(map[string][]string, len(set))
	for pkg, cs := range set {
		list := make([]string, 0, len(cs))
		for c := range cs {
			list = append(list, c)
		}
		sort.Strings(list)
		out[pkg] = list
	}
	return out, nil
}

// PackageMeta is what an operator may say about a package after intake:
// what kind of update it is and which CVEs it fixes. Nil leaves a field as
// it is.
type PackageMeta struct {
	Classification *string  `json:"classification"`
	CVEs           []string `json:"cves"`
}

// SetPackageMeta records the classification and/or the CVE list of a package.
// The CVE list replaces the operator-recorded one whole; CVEs named in the
// title always count.
func (s *Service) SetPackageMeta(ctx context.Context, tenantID uuid.UUID, actor, id string, m PackageMeta) (Package, error) {
	var cves []string
	if m.CVEs != nil {
		seen := map[string]bool{}
		for _, raw := range m.CVEs {
			c, ok := NormalizeCVE(raw)
			if !ok {
				return Package{}, errf(ErrInvalid, "%q is not a CVE id (CVE-YYYY-NNNN)", raw)
			}
			if !seen[c] {
				seen[c] = true
				cves = append(cves, c)
			}
		}
		if len(cves) > 500 {
			return Package{}, errf(ErrInvalid, "at most 500 CVEs per package")
		}
	}
	if m.Classification != nil && !ValidClassification(*m.Classification) {
		return Package{}, errf(ErrInvalid, "classification must be security, critical, feature, driver or third_party")
	}
	var out Package
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := s.loadPackage(ctx, tx, id)
		if err != nil {
			return err
		}
		detail := map[string]any{}
		if m.Classification != nil {
			if _, err := tx.Exec(ctx, `update patch_packages set classification = $2 where package_id = $1`, id, *m.Classification); err != nil {
				return err
			}
			detail["classification"] = *m.Classification
		}
		if m.CVEs != nil {
			if _, err := tx.Exec(ctx, `delete from patch_package_cves where package_id = $1`, id); err != nil {
				return err
			}
			for _, c := range cves {
				if _, err := tx.Exec(ctx, `
					insert into patch_package_cves (tenant_id, package_id, cve_id, added_by) values ($1, $2, $3, $4)`,
					tenantID, id, c, actor); err != nil {
					return err
				}
			}
			detail["cves"] = nonNil(cves)
		}
		if len(detail) == 0 {
			out = p
			return nil
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.meta_changed", ObjectType: "package", ObjectID: id, PackageID: id, Details: detail}); err != nil {
			return err
		}
		out, err = s.loadPackage(ctx, tx, id)
		return err
	})
	return out, err
}
