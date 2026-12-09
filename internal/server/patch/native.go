package patch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Native-source packages on the server (manifest/native.go).
//
// An operator approves "upgrade openssl to 3.0.2-0ubuntu1.15 from the
// configured repositories", "install KB5043080 from WSUS", "refresh firefox
// to snap revision 4650", "flash this device to 1.4.2 with fwupd". The server
// creates a catalogue row of kind native for it -- quarantined, like any new
// package, so it goes through the same approvals, deployments, rings,
// verification and audit as a bundle package. It holds no payload and the
// server downloads nothing: the endpoint's own tool fetches from the vendor
// (vendor-first) and the signed ticket pins the exact version.

// NewNativePackage is what an operator asks for.
type NewNativePackage struct {
	Source  string `json:"source"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// KB is required for Windows Update (verification is by KB).
	KB       string `json:"kb,omitempty"`
	Title    string `json:"title,omitempty"`
	Severity string `json:"severity"`
	Channel  string `json:"channel,omitempty"`
	Remote   string `json:"remote,omitempty"`
	// VendorRecovery (fwupd): the operator declares, from the device
	// vendor's documentation, that a failed flash can be recovered.
	VendorRecovery bool     `json:"vendor_recovery,omitempty"`
	CVEs           []string `json:"cves,omitempty"`
}

// nativePackageID is stable for one source, name and pin, so asking twice
// finds the existing row instead of adding a second.
func nativePackageID(n manifest.Native, kb string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{n.Source, n.Name, n.Version, strings.ToUpper(kb)}, "\x00")))
	return "native-" + hex.EncodeToString(sum[:])[:32]
}

func (n NewNativePackage) manifest() manifest.Package {
	nat := &manifest.Native{Source: strings.TrimSpace(n.Source), Name: strings.TrimSpace(n.Name),
		Version: strings.TrimSpace(n.Version), Channel: strings.TrimSpace(n.Channel), Remote: strings.TrimSpace(n.Remote),
		VendorRecovery: n.VendorRecovery}
	if nat.Source == manifest.NativeWindowsUpdate {
		nat.Name = strings.ToLower(nat.Name)
	}
	kb := strings.ToUpper(strings.TrimSpace(n.KB))
	p := manifest.Package{
		PackageID: nativePackageID(*nat, kb), Kind: manifest.KindNative, KB: kb,
		Severity: strings.ToLower(strings.TrimSpace(n.Severity)), Version: nat.Version,
		Applicability: manifest.Applicability{OS: manifest.NativeOS(nat.Source), Arch: "any"},
		Native:        nat, CVEs: manifest.NormalizeCVEs(n.CVEs),
	}
	if p.Severity == "" {
		p.Severity = "moderate"
	}
	if manifest.IsRepoManager(nat.Source) {
		p.PackageName = nat.Name
	}
	p.Title = strings.TrimSpace(n.Title)
	if p.Title == "" {
		p.Title = nativeTitle(*nat, kb)
	}
	if len(p.Title) > 255 {
		p.Title = p.Title[:255]
	}
	p.Vendor = map[string]string{
		manifest.NativeApt: "apt repositories", manifest.NativeDnf: "dnf repositories", manifest.NativeYum: "yum repositories",
		manifest.NativeZypper: "zypper repositories", manifest.NativeSnap: "Snap Store", manifest.NativeFlatpak: "Flatpak remote",
		manifest.NativeWindowsUpdate: "Windows Update (WSUS or Microsoft Update)", manifest.NativeFwupd: "fwupd (LVFS)",
	}[nat.Source]
	return p
}

func nativeTitle(n manifest.Native, kb string) string {
	switch {
	case manifest.IsRepoManager(n.Source):
		return fmt.Sprintf("%s %s (%s)", n.Name, n.Version, n.Source)
	case n.Source == manifest.NativeSnap:
		return fmt.Sprintf("snap %s revision %s", n.Name, n.Version)
	case n.Source == manifest.NativeFlatpak:
		return fmt.Sprintf("flatpak %s commit %.12s", n.Name, n.Version)
	case n.Source == manifest.NativeWindowsUpdate:
		return kb + " from Windows Update"
	case n.Source == manifest.NativeFwupd:
		return fmt.Sprintf("Firmware %s for fwupd device %.8s", n.Version, n.Name)
	}
	return n.Name
}

// CreateNativePackage adds a quarantined native-source package. It needs the
// usual approvals before any deployment can use it.
func (s *Service) CreateNativePackage(ctx context.Context, tenantID uuid.UUID, actor string, in NewNativePackage) (Package, error) {
	mp := in.manifest()
	if err := manifest.ValidateNative(mp); err != nil {
		return Package{}, errf(ErrInvalid, "%v", err)
	}
	var out Package
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists(select 1 from patch_packages where package_id = $1)`, mp.PackageID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errf(ErrConflict, "this native package is already in the catalogue as %s", mp.PackageID)
		}
		now := s.nowStr()
		// One bundle row per native package: patch_packages references a
		// bundle, and this records who asked for it and when.
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, source, sequence, key_id, state, filename,
				file_sha256, file_size, received_at, package_count, checks, error)
			values ($1,$2,$3,'native',0,'','validated',$4,'',0,$5,1,'[]','')`,
			store.NewID(), tenantID, mp.PackageID, "native:"+mp.Native.Source, s.now()); err != nil {
			return err
		}
		cves, reboot, recovery := recordColumns(mp)
		if _, err := tx.Exec(ctx, `
			insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
				product_code, severity, release_date, supersedes, applicability, file_name, size, sha256,
				source_url, vendor_signature, quarantine_path, state, state_reason, state_by, state_at,
				created_at, package_name, formats, cves, reboot, recovery)
			values ($1,$2,$3,$3,$4,$5,'native',$6,$7,'',$8,'','[]',$9,'',0,'','',$10,'',
				'quarantined','native source requested',$11,$12,$12,$13,$14,$15,$16,$17)`,
			store.NewID(), tenantID, mp.PackageID, mp.Title, mp.Vendor, mp.Version, mp.KB, mp.Severity,
			string(mustJSON(mp.Applicability)), string(mustJSON(mp.VendorSignature)), actor, now, mp.PackageName,
			formatsJSON(mp), string(cves), reboot, recovery); err != nil {
			return err
		}
		for _, c := range mp.CVEs {
			if _, err := tx.Exec(ctx, `insert into patch_package_cves (tenant_id, package_id, cve_id, added_by) values ($1,$2,$3,$4)
				on conflict do nothing`, tenantID, mp.PackageID, c, actor); err != nil {
				return err
			}
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.native_requested", ObjectType: "package",
			ObjectID: mp.PackageID, PackageID: mp.PackageID,
			Details: map[string]any{"source": mp.Native.Source, "name": mp.Native.Name, "version": mp.Native.Version,
				"kb": mp.KB, "vendor_recovery": mp.Native.VendorRecovery}}); err != nil {
			return err
		}
		var err error
		out, err = s.loadPackage(ctx, tx, mp.PackageID)
		return err
	})
	return out, err
}

// nativeMethods fills the catalogue methods of a native package.
func nativeMethods(p Package, m *CatalogueMethods) {
	n := p.Native
	switch {
	case manifest.IsRepoManager(n.Source):
		m.Discovery = "The device's configured " + n.Source + " repositories offer it (read from the local cache)."
		m.Deploy = n.Source + ", non-interactively, pinned to " + n.Name + " " + n.Version + "; an upgrade only, never a new package."
		m.Verify = "The installed version read from the package database (dpkg or rpm) equals the pinned version." + verifyNotExit
	case n.Source == manifest.NativeSnap:
		m.Discovery = "snap list."
		m.Deploy = "snap refresh to the pinned revision."
		m.Verify = "snap list shows the pinned revision." + verifyNotExit
	case n.Source == manifest.NativeFlatpak:
		m.Discovery = "flatpak list."
		m.Deploy = "flatpak update to the pinned commit."
		m.Verify = "flatpak shows the pinned commit deployed." + verifyNotExit
	case n.Source == manifest.NativeWindowsUpdate:
		m.Discovery = "The Windows Update Agent's last scan, from the device's WSUS server or Microsoft Update."
		m.Deploy = "The Windows Update Agent downloads and installs this update id from the same service. Licence terms are not accepted by the agent."
		m.Verify = "The KB is in the installed-update list." + verifyNotExit
	case n.Source == manifest.NativeFwupd:
		m.Discovery = "fwupd: the device id and its firmware version (fwupdmgr get-devices)."
		m.Deploy = "fwupdmgr install of the pinned version, only when the device is dual-image or the package declares vendor recovery, and only on AC power with enough charge."
		m.Verify = "fwupd reports the device at the pinned version." + verifyNotExit
	}
}

// nativePresentOn: inventory proves native package p at its pinned version.
func nativePresentOn(inv []InventoryItem, p Package) (bool, string, string) {
	n := p.Native
	if n == nil {
		return false, "", ""
	}
	for _, it := range inv {
		var ok bool
		switch {
		case manifest.IsRepoManager(n.Source):
			ok = it.Kind == "pkg" && it.ID == n.Name && sameNativeVersion(it.Version, n.Version)
		case n.Source == manifest.NativeSnap:
			ok = it.Kind == "snap" && it.ID == n.Name && it.Ref == n.Version
		case n.Source == manifest.NativeFlatpak:
			ok = it.Kind == "flatpak" && it.ID == n.Name && it.Ref != "" && strings.HasPrefix(n.Version, it.Ref)
		case n.Source == manifest.NativeWindowsUpdate:
			ok = it.Kind == "kb" && p.KB != "" && strings.EqualFold(it.ID, p.KB)
		case n.Source == manifest.NativeFwupd:
			ok = it.Kind == "firmware" && it.ID == "fwupd:"+n.Name && it.Version == n.Version
		}
		if ok {
			return true, "inventory shows " + evidenceLine(it), evidenceLine(it)
		}
	}
	return false, "", ""
}

// sameNativeVersion compares a reported package version with the pin: an
// epoch of 0 is the same as none (dpkg and rpm both read it so). A newer
// version does not prove the pin; the pin is what was approved.
func sameNativeVersion(have, want string) bool {
	norm := func(v string) string {
		v = strings.TrimSpace(v)
		if e, rest, ok := strings.Cut(v, ":"); ok && e == "0" {
			return rest
		}
		return v
	}
	return norm(have) == norm(want)
}

// knownNativeSources keeps the sources this server knows from a sync.
func knownNativeSources(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		if manifest.NativeOS(s) != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// nativeUnavailable says why device e cannot install native package p, ""
// when it can (or p is not native).
func nativeUnavailable(p Package, e Endpoint) string {
	if p.Kind != manifest.KindNative || p.Native == nil {
		return ""
	}
	for _, s := range e.NativeSources {
		if s == p.Native.Source {
			return ""
		}
	}
	return "this device's agent does not install from " + p.Native.Source + " (the tool is absent, or the agent is older than native-source installs)"
}
