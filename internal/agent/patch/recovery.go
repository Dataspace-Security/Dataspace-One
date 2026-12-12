package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// A recovery artifact is the copy or the version the agent read before a
// write. Firmware is refused when there is no image to copy. A later read
// is "rolled back" only when it equals the version stored here.

const recoveryDirName = "recovery"

// ErrNoFirmwareImage means the hardware did not return the current image.
var ErrNoFirmwareImage = errors.New("the hardware did not return the current firmware image; the write was not started")

// ErrNoRecoveryCopy means there is nothing to put back.
var ErrNoRecoveryCopy = errors.New("there is no recovery copy to put back")

// Artifact is what was held before a write.
type Artifact struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
	HasCopy bool   `json:"has_copy"`
	File    string `json:"-"`
}

type recoveryMeta struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
	HasCopy bool   `json:"has_copy"`
}

// recoveryDir is the folder that holds one artifact. A device id such as
// "bios:latitude 7440" is not a legal Windows folder name (the colon), so
// there the characters Windows refuses become underscores; elsewhere the id
// is used as it is, so artifacts already held keep their place.
func recoveryDir(dataDir, id string) string {
	if runtime.GOOS == "windows" {
		id = strings.Map(func(r rune) rune {
			if strings.ContainsRune(`<>:"/\|?*`, r) || r < 0x20 {
				return '_'
			}
			return r
		}, id)
	}
	return filepath.Join(dataDir, "patch", recoveryDirName, id)
}

// Hold stores a recovery artifact under the agent data directory.
// A firmware artifact requires a non-empty image file. A package may be
// held as the version that was read when there is no file to copy.
func Hold(dataDir, id, kind, version, source string) (Artifact, error) {
	id = strings.TrimSpace(id)
	kind = strings.TrimSpace(kind)
	version = strings.TrimSpace(version)
	if id == "" || kind == "" || version == "" || strings.Contains(id, "..") {
		return Artifact{}, errors.New("a recovery artifact needs an id, a kind and the version that was read")
	}
	dir := recoveryDir(dataDir, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Artifact{}, err
	}
	art := Artifact{ID: id, Kind: kind, Version: version}
	if kind == "firmware" || strings.TrimSpace(source) != "" {
		if err := copyArtifact(source, filepath.Join(dir, "copy")); err != nil {
			if kind == "firmware" {
				return Artifact{}, ErrNoFirmwareImage
			}
			return Artifact{}, err
		}
		art.HasCopy = true
		art.File = filepath.Join(dir, "copy")
	}
	body, err := json.Marshal(recoveryMeta{ID: id, Kind: kind, Version: version, HasCopy: art.HasCopy})
	if err != nil {
		return Artifact{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), body, 0o600); err != nil {
		return Artifact{}, err
	}
	return art, nil
}

// Load reads an artifact held earlier.
func Load(dataDir, id string) (Artifact, error) {
	id = strings.TrimSpace(id)
	dir := recoveryDir(dataDir, id)
	body, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return Artifact{}, err
	}
	var meta recoveryMeta
	if err := json.Unmarshal(body, &meta); err != nil || meta.Version == "" {
		return Artifact{}, errors.New("the recovery artifact could not be read")
	}
	art := Artifact{ID: meta.ID, Kind: meta.Kind, Version: meta.Version, HasCopy: meta.HasCopy}
	if meta.HasCopy {
		art.File = filepath.Join(dir, "copy")
	}
	return art, nil
}

// PutBack copies the held image onto dest. It does not call the copy a
// rollback; the caller reads the version afterwards.
func PutBack(art Artifact, dest string) error {
	if !art.HasCopy || art.File == "" {
		return ErrNoRecoveryCopy
	}
	return copyArtifact(art.File, dest)
}

// RolledBack reports whether the version read after recovery is the one held.
func RolledBack(held, readBack string) bool {
	held = strings.TrimSpace(held)
	readBack = strings.TrimSpace(readBack)
	return held != "" && held == readBack
}

func copyArtifact(source, dest string) error {
	in, err := os.Open(source)
	if err != nil {
		return ErrNoFirmwareImage
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return ErrNoFirmwareImage
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

// firmwareImage is a platform that can read the firmware now on the device.
// A platform that cannot is not asked to write firmware.
type firmwareImage interface {
	FirmwareImage(ctx context.Context, p manifest.Package) (version, path string, err error)
}

// firmwareVersioner is a platform that reads the firmware version for a
// detect id ("bios:<model>"); found is false when this device is another
// model.
type firmwareVersioner interface {
	FirmwareVersion(detectID string) (version string, found bool)
}

func recoveryID(p manifest.Package) string {
	if p.Firmware != nil && strings.TrimSpace(p.Firmware.DetectID) != "" {
		return strings.TrimSpace(p.Firmware.DetectID)
	}
	for _, id := range []string{p.PackageID, p.ProductCode, p.PackageName, p.KB} {
		if strings.TrimSpace(id) != "" {
			return strings.TrimSpace(id)
		}
	}
	return ""
}

// beforeWrite holds a recovery artifact. Firmware is not written when the
// current image cannot be stored. A package that is already installed holds
// the version that was read; a first install has nothing to hold.
func (m *Manager) beforeWrite(ctx context.Context, pkg manifest.Package) (Result, bool) {
	id := recoveryID(pkg)
	if pkg.Kind == manifest.KindFirmware && pkg.Firmware != nil && pkg.Firmware.VendorRecovery {
		// P2: the vendor's updater recovers itself; the agent holds the
		// version it read, which is what a later read is compared with.
		fv, ok := m.opt.Platform.(firmwareVersioner)
		if !ok {
			return Result{State: "not_applicable", ExitCode: -1, Detail: "unsupported on this device: this platform cannot read its firmware version"}, true
		}
		ver, found := fv.FirmwareVersion(pkg.Firmware.DetectID)
		if !found {
			return Result{State: "not_applicable", ExitCode: -1, Detail: "this device is not " + pkg.Firmware.DetectID + "; the firmware was not run"}, true
		}
		if _, err := Hold(m.opt.DataDir, id, "firmware-version", ver, ""); err != nil {
			return Result{State: "failed", ExitCode: -1, Detail: err.Error()}, true
		}
		return Result{}, false
	}
	if pkg.Kind == manifest.KindFirmware {
		ver, path := "", ""
		var err error
		r, ok := m.opt.Platform.(firmwareImage)
		if !ok {
			// P2: no platform can read the current image yet, so firmware is
			// unsupported here. That is not an install failure: report it
			// not applicable so it uses no retry and cannot pause a ring.
			return Result{State: "not_applicable", ExitCode: -1, Detail: "unsupported on this device: " + ErrNoFirmwareImage.Error()}, true
		}
		ver, path, err = r.FirmwareImage(ctx, pkg)
		if err != nil || strings.TrimSpace(ver) == "" || strings.TrimSpace(path) == "" {
			return Result{State: "failed", ExitCode: -1, Detail: ErrNoFirmwareImage.Error()}, true
		}
		if _, err := Hold(m.opt.DataDir, id, "firmware", ver, path); err != nil {
			return Result{State: "failed", ExitCode: -1, Detail: err.Error()}, true
		}
		return Result{}, false
	}
	if ver := installedVersion(m.opt.Platform, pkg); ver != "" && id != "" {
		_, _ = Hold(m.opt.DataDir, id, "package", ver, "")
	}
	return Result{}, false
}

// afterRollback keeps a vendor uninstall result when nothing was held.
// When an artifact was held, the result is rolled back only if the version
// read now matches it.
func (m *Manager) afterRollback(pkg manifest.Package, res Result) Result {
	art, err := Load(m.opt.DataDir, recoveryID(pkg))
	if err != nil {
		return res
	}
	read := installedVersion(m.opt.Platform, pkg)
	if RolledBack(art.Version, read) {
		res.State = "installed"
		res.Detail = "rolled back to " + art.Version
		return res
	}
	return Result{State: "failed", ExitCode: -1, Detail: "not rolled back: the version read after recovery does not match the held copy"}
}

func installedVersion(plat Platform, pkg manifest.Package) string {
	if plat == nil {
		return ""
	}
	items, _, err := plat.Inventory()
	if err != nil {
		return ""
	}
	want := map[string]bool{}
	for _, id := range []string{pkg.KB, pkg.ProductCode, pkg.PackageName, pkg.PackageID} {
		if s := strings.ToLower(strings.TrimSpace(id)); s != "" {
			want[s] = true
		}
	}
	if pkg.Firmware != nil {
		if s := strings.ToLower(strings.TrimSpace(pkg.Firmware.DetectID)); s != "" {
			want[s] = true
		}
	}
	for _, it := range items {
		if want[strings.ToLower(it.ID)] || want[strings.ToLower(it.Name)] {
			if v := strings.TrimSpace(it.Version); v != "" {
				return v
			}
		}
	}
	return ""
}
