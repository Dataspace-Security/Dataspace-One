package patch

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RepoUpdateKind is the inventory kind a Linux agent reports for an update
// its machine's own package repositories offer (apt, dnf, yum, zypper, apk,
// pacman), read from the local cache. It proves nothing is installed; it is
// what an operator may bring into the internal repository.
const RepoUpdateKind = "repo_update"

// RepoUpdate is one package the machines' repositories offer, across the fleet.
type RepoUpdate struct {
	Package   string   `json:"package"`
	Manager   string   `json:"manager"`
	Candidate string   `json:"candidate"`
	Installed string   `json:"installed,omitempty"`
	Devices   int      `json:"devices"`
	Hostnames []string `json:"hostnames"`
	// InCatalog: the internal repository already holds this package at the
	// candidate version or later, or a native package pins this candidate.
	InCatalog bool `json:"in_catalog"`
	// Ref is the source's own id: the Windows Update update id, needed to
	// bring a WSUS or Microsoft Update update in as a native package.
	Ref string `json:"ref,omitempty"`
	// Name is the display name when it differs from Package (an fwupd
	// device's name).
	Name string `json:"name,omitempty"`
}

// RepoUpdates lists what the tenant's Linux machines' own repositories offer,
// most widespread first.
func (s *Service) RepoUpdates(ctx context.Context, tenantID uuid.UUID) ([]RepoUpdate, error) {
	var out []RepoUpdate
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		eps, err := listEndpoints(ctx, tx)
		if err != nil {
			return err
		}
		catalog := map[string]string{}
		rows, err := tx.Query(ctx, `select package_name, version from patch_packages
			where package_name != '' and kind in ('deb', 'rpm', 'apk', 'pacman')`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n, v string
			if err := rows.Scan(&n, &v); err != nil {
				rows.Close()
				return err
			}
			if cur, ok := catalog[n]; !ok || VersionAtLeast(v, cur) {
				catalog[n] = v
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		pkgs, err := tx.Query(ctx, `select formats, kb from patch_packages where kind = 'native' and state not in ('rejected', 'purged')`)
		if err != nil {
			return err
		}
		for pkgs.Next() {
			var formats, kb string
			if err := pkgs.Scan(&formats, &kb); err != nil {
				pkgs.Close()
				return err
			}
			var f packageFormats
			if json.Unmarshal([]byte(formats), &f) == nil && f.Native != nil {
				catalog[nativeKey(f.Native.Source, f.Native.Name, f.Native.Version, kb)] = "native"
			}
		}
		pkgs.Close()
		if err := pkgs.Err(); err != nil {
			return err
		}
		out = repoUpdatesFrom(eps, catalog)
		return nil
	})
	return out, err
}

// nativeKey names a native package for the "already in the catalogue"
// check: Windows Update by KB (its candidate), the others by name and pin.
func nativeKey(source, name, version, kb string) string {
	if source == "windows_update" {
		return "\x00native\x00windows_update\x00" + strings.ToUpper(kb)
	}
	return "\x00native\x00" + source + "\x00" + name + "\x00" + version
}

func repoUpdatesFrom(eps []Endpoint, catalog map[string]string) []RepoUpdate {
	type key struct{ pkg, manager, candidate string }
	by := map[key]*RepoUpdate{}
	for _, e := range eps {
		if e.RetiredAt != "" {
			continue
		}
		installed := map[string]string{}
		for _, it := range e.Inventory {
			if it.Kind == "pkg" {
				installed[it.ID] = it.Version
			}
		}
		for _, it := range e.Inventory {
			if it.Kind != RepoUpdateKind || it.ID == "" || it.Version == "" {
				continue
			}
			k := key{it.ID, it.Source, it.Version}
			u := by[k]
			if u == nil {
				u = &RepoUpdate{Package: it.ID, Manager: it.Source, Candidate: it.Version, Installed: installed[it.ID], Ref: it.Ref}
				if it.Name != "" && it.Name != it.ID {
					u.Name = it.Name
				}
				if have, ok := catalog[it.ID]; ok && have != "native" && VersionAtLeast(have, it.Version) {
					u.InCatalog = true
				}
				if catalog[nativeKey(it.Source, it.ID, it.Version, it.Version)] == "native" {
					u.InCatalog = true
				}
				by[k] = u
			}
			u.Devices++
			if len(u.Hostnames) < 20 {
				u.Hostnames = append(u.Hostnames, e.Hostname)
			}
		}
	}
	out := make([]RepoUpdate, 0, len(by))
	for _, u := range by {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Devices != out[j].Devices {
			return out[i].Devices > out[j].Devices
		}
		return out[i].Package < out[j].Package
	})
	return out
}
