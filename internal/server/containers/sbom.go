package containers

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// SBOM formats.
const (
	FormatCycloneDX = "cyclonedx"
	FormatSPDX      = "spdx"
)

// MaxSBOMBytes bounds an uploaded SBOM.
const MaxSBOMBytes = 16 << 20

// PURL builds a package URL for a package read from an image.
func PURL(p Package, os OSRelease) string {
	if p.PURL != "" {
		return p.PURL
	}
	ns := os.ID
	switch p.Ecosystem {
	case EcoAPK:
		if ns == "" {
			ns = "alpine"
		}
	case EcoDeb:
		if ns == "" {
			ns = "debian"
		}
	case EcoRPM:
		if ns == "" {
			ns = "redhat"
		}
	default:
		return ""
	}
	q := url.Values{}
	if p.Arch != "" {
		q.Set("arch", p.Arch)
	}
	if os.ID != "" && os.VersionID != "" {
		q.Set("distro", os.ID+"-"+os.VersionID)
	}
	s := "pkg:" + p.Ecosystem + "/" + url.PathEscape(ns) + "/" + url.PathEscape(p.Name) + "@" + url.PathEscape(p.Version)
	if len(q) > 0 {
		s += "?" + q.Encode()
	}
	return s
}

// CycloneDX JSON, the subset written and read.
type cdxBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber,omitempty"`
	Version      int            `json:"version"`
	Metadata     *cdxMetadata   `json:"metadata,omitempty"`
	Components   []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp,omitempty"`
	Tools     *struct {
		Components []cdxComponent `json:"components"`
	} `json:"tools,omitempty"`
	Component *cdxComponent `json:"component,omitempty"`
}

type cdxComponent struct {
	Type    string `json:"type"`
	BOMRef  string `json:"bom-ref,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

// CycloneDX writes a CycloneDX 1.5 JSON SBOM for an image: one library
// component per package, with a purl. The serial number is derived from the
// image digest and the package list, so the same image yields the same SBOM.
func CycloneDX(imageRef, digest string, inv Inventory, at time.Time) ([]byte, error) {
	h := sha256.New()
	fmt.Fprintf(h, "%s@%s\n", imageRef, digest)
	comps := make([]cdxComponent, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		purl := PURL(p, inv.OS)
		fmt.Fprintf(h, "%s\n", purl)
		ref := purl
		if ref == "" {
			ref = p.Ecosystem + ":" + p.Name + "@" + p.Version
		}
		comps = append(comps, cdxComponent{Type: "library", BOMRef: ref, Name: p.Name, Version: p.Version, PURL: purl})
	}
	sum := h.Sum(nil)
	serial := fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", sum[0:4], sum[4:6], append([]byte{0x50 | sum[6]&0x0f}, sum[7]), append([]byte{0x80 | sum[8]&0x3f}, sum[9]), sum[10:16])
	bom := cdxBOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.5", SerialNumber: serial, Version: 1,
		Metadata: &cdxMetadata{
			Timestamp: at.UTC().Format(time.RFC3339),
			Component: &cdxComponent{Type: "container", BOMRef: imageRef + "@" + digest, Name: imageRef, Version: digest},
		},
		Components: comps,
	}
	bom.Metadata.Tools = &struct {
		Components []cdxComponent `json:"components"`
	}{Components: []cdxComponent{{Type: "application", Name: "DSS One"}}}
	// purls carry "&" between qualifiers; write it as itself, not &.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bom); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParsedSBOM is what an uploaded SBOM names.
type ParsedSBOM struct {
	Format   string    `json:"format"`
	Subject  string    `json:"subject,omitempty"`
	Packages []Package `json:"packages"`
}

// ParseSBOM reads a CycloneDX (JSON, any 1.x) or SPDX 2.x JSON document and
// returns its components as packages. The ecosystem comes from each purl;
// a component without one is kept as "other".
func ParseSBOM(data []byte) (ParsedSBOM, error) {
	if len(data) > MaxSBOMBytes {
		return ParsedSBOM{}, errors.New("containers: an SBOM larger than 16 MB")
	}
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return ParsedSBOM{}, errors.New("containers: the SBOM is not JSON (CycloneDX JSON or SPDX JSON are read)")
	}
	var out ParsedSBOM
	switch {
	case probe.BOMFormat == "CycloneDX":
		var bom cdxBOM
		if err := json.Unmarshal(data, &bom); err != nil {
			return ParsedSBOM{}, errors.New("containers: the CycloneDX document is not readable")
		}
		out.Format = FormatCycloneDX
		if bom.Metadata != nil && bom.Metadata.Component != nil {
			out.Subject = bom.Metadata.Component.Name
		}
		for _, c := range bom.Components {
			if c.Type == "container" || c.Type == "operating-system" {
				continue
			}
			out.Packages = append(out.Packages, fromPURL(c.Name, c.Version, c.PURL))
		}
	case strings.HasPrefix(probe.SPDXVersion, "SPDX-2"):
		var doc struct {
			Name     string `json:"name"`
			Packages []struct {
				SPDXID       string `json:"SPDXID"`
				Name         string `json:"name"`
				VersionInfo  string `json:"versionInfo"`
				ExternalRefs []struct {
					Category string `json:"referenceCategory"`
					Type     string `json:"referenceType"`
					Locator  string `json:"referenceLocator"`
				} `json:"externalRefs"`
			} `json:"packages"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return ParsedSBOM{}, errors.New("containers: the SPDX document is not readable")
		}
		out.Format = FormatSPDX
		out.Subject = doc.Name
		for _, p := range doc.Packages {
			purl := ""
			for _, r := range p.ExternalRefs {
				if r.Type == "purl" {
					purl = r.Locator
					break
				}
			}
			out.Packages = append(out.Packages, fromPURL(p.Name, p.VersionInfo, purl))
		}
	default:
		return ParsedSBOM{}, errors.New("containers: not a CycloneDX or SPDX JSON document")
	}
	kept := out.Packages[:0]
	for _, p := range out.Packages {
		if p.Name != "" && p.Version != "" && len(p.Name) <= 300 && len(p.Version) <= 200 {
			kept = append(kept, p)
		}
	}
	out.Packages = SortPackages(kept)
	return out, nil
}

// fromPURL keeps name and version as the document gives them and takes the
// ecosystem (and the name and version, when they are missing) from the purl.
func fromPURL(name, version, purl string) Package {
	p := Package{Ecosystem: EcoOther, Name: strings.TrimSpace(name), Version: strings.TrimSpace(version), PURL: strings.TrimSpace(purl)}
	if !strings.HasPrefix(p.PURL, "pkg:") {
		p.PURL = ""
		return p
	}
	rest := strings.TrimPrefix(p.PURL, "pkg:")
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	typ, path, _ := strings.Cut(rest, "/")
	switch typ {
	case EcoDeb, EcoAPK, EcoRPM:
		p.Ecosystem = typ
	}
	at := strings.LastIndexByte(path, '@')
	if at > 0 {
		if v, err := url.PathUnescape(path[at+1:]); err == nil && p.Version == "" {
			p.Version = v
		}
		path = path[:at]
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:]
	}
	if n, err := url.PathUnescape(path); err == nil && p.Name == "" {
		p.Name = n
	}
	return p
}
