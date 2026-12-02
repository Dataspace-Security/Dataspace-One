package acquire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// fetchWingetREST reads one package version from Microsoft's manifest
// service. The installer URL and SHA-256 in that answer are the same values
// the community YAML carries, so a hit does not touch GitHub.
func fetchWingetREST(ctx context.Context, hc *http.Client, id, version string) (*WingetManifest, string, error) {
	u := strings.TrimRight(wingetRESTBase, "/") + "/" + url.PathEscape(id)
	if !strings.HasPrefix(u, "https://") {
		return nil, "", fmt.Errorf("winget manifest service URL must be https: %s", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", err
	}
	body, err := doRead(ctx, hc, req, maxWingetManifest)
	if err != nil {
		var he *HTTPStatusError
		if errors.As(err, &he) && he.Code == http.StatusNotFound {
			return nil, u, ErrWingetNotFound
		}
		return nil, u, err
	}
	m, err := parseWingetREST(body, id, version)
	if err != nil {
		return nil, u, err
	}
	return m, u, nil
}

type restManifest struct {
	Data restPackage `json:"Data"`
	restPackage
}

type restPackage struct {
	PackageIdentifier string        `json:"PackageIdentifier"`
	Versions          []restVersion `json:"Versions"`
}

type restVersion struct {
	PackageVersion string          `json:"PackageVersion"`
	DefaultLocale  restLocale      `json:"DefaultLocale"`
	Installers     []restInstaller `json:"Installers"`
}

type restLocale struct {
	PackageName string `json:"PackageName"`
	Publisher   string `json:"Publisher"`
}

type restInstaller struct {
	Architecture         string       `json:"Architecture"`
	InstallerType        string       `json:"InstallerType"`
	NestedInstallerType  string       `json:"NestedInstallerType"`
	Scope                string       `json:"Scope"`
	InstallerLocale      string       `json:"InstallerLocale"`
	InstallerURL         string       `json:"InstallerUrl"`
	InstallerSha256      string       `json:"InstallerSha256"`
	ProductCode          string       `json:"ProductCode"`
	ReleaseDate          string       `json:"ReleaseDate"`
	PackageFamilyName    string       `json:"PackageFamilyName"`
	InstallerSwitches    restSwitches `json:"InstallerSwitches"`
	AppsAndFeatures      []restARP    `json:"AppsAndFeaturesEntries"`
	NestedInstallerFiles []restNested `json:"NestedInstallerFiles"`
	Commands             []string     `json:"Commands"`
}

type restSwitches struct {
	Silent             string `json:"Silent"`
	SilentWithProgress string `json:"SilentWithProgress"`
	Custom             string `json:"Custom"`
}

type restARP struct {
	DisplayName    string `json:"DisplayName"`
	DisplayVersion string `json:"DisplayVersion"`
	Publisher      string `json:"Publisher"`
	ProductCode    string `json:"ProductCode"`
	UpgradeCode    string `json:"UpgradeCode"`
}

type restNested struct {
	RelativeFilePath     string `json:"RelativeFilePath"`
	PortableCommandAlias string `json:"PortableCommandAlias"`
}

func parseWingetREST(b []byte, id, version string) (*WingetManifest, error) {
	var doc restManifest
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("winget manifest service: %w", err)
	}
	pkg := doc.Data
	if pkg.PackageIdentifier == "" {
		pkg = doc.restPackage
	}
	if pkg.PackageIdentifier == "" {
		return nil, errors.New("winget manifest service returned no package")
	}
	if !strings.EqualFold(pkg.PackageIdentifier, id) {
		return nil, fmt.Errorf("winget manifest service returned %s, not %s", pkg.PackageIdentifier, id)
	}
	var ver *restVersion
	for i := range pkg.Versions {
		if pkg.Versions[i].PackageVersion == version {
			ver = &pkg.Versions[i]
			break
		}
	}
	if ver == nil {
		return nil, ErrWingetNotFound
	}
	m := &WingetManifest{
		ID: id, Version: version,
		PackageName: ver.DefaultLocale.PackageName,
		Publisher:   ver.DefaultLocale.Publisher,
	}
	for _, in := range ver.Installers {
		item := WingetInstaller{
			Architecture:        in.Architecture,
			InstallerType:       strings.ToLower(in.InstallerType),
			NestedInstallerType: strings.ToLower(in.NestedInstallerType),
			Scope:               strings.ToLower(in.Scope),
			Locale:              in.InstallerLocale,
			URL:                 in.InstallerURL,
			SHA256:              strings.ToLower(in.InstallerSha256),
			ProductCode:         in.ProductCode,
			ReleaseDate:         in.ReleaseDate,
			PackageFamilyName:   in.PackageFamilyName,
			Commands:            in.Commands,
			Switches: WingetSwitches{
				Silent: in.InstallerSwitches.Silent, SilentWithProgress: in.InstallerSwitches.SilentWithProgress,
				Custom: in.InstallerSwitches.Custom,
			},
		}
		for _, a := range in.AppsAndFeatures {
			item.ARP = append(item.ARP, WingetARPEntry{
				DisplayName: a.DisplayName, DisplayVersion: a.DisplayVersion, Publisher: a.Publisher,
				ProductCode: a.ProductCode, UpgradeCode: a.UpgradeCode,
			})
		}
		for _, n := range in.NestedInstallerFiles {
			item.NestedInstallerFiles = append(item.NestedInstallerFiles, n.RelativeFilePath)
			item.NestedAliases = append(item.NestedAliases, n.PortableCommandAlias)
		}
		m.Installers = append(m.Installers, item)
	}
	if len(m.Installers) == 0 {
		return nil, errors.New("winget manifest service lists no installers")
	}
	return m, nil
}
