package agent

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// repairArgv is the per-app repair command, when the manifest names one.
// The payload path is the program; these are its arguments and are not
// passed through a shell. Empty means the kind's own repair (msiexec /fa,
// or re-running the installer).
func repairArgv(p manifest.Package) []string {
	if p.Repair != nil && len(p.Repair.Args) > 0 {
		return p.Repair.Args
	}
	if p.Exe != nil && len(p.Exe.RepairArgs) > 0 {
		return p.Exe.RepairArgs
	}
	return nil
}

// channelInventory is what a successful driver, firmware or feature
// install adds to inventory. why is set when the package cannot be run.
func channelInventory(p manifest.Package) (patchtypes.InventoryItem, string) {
	switch p.Kind {
	case manifest.KindDriver:
		if p.Driver == nil || p.Driver.InfName == "" {
			return patchtypes.InventoryItem{}, "driver package has no inf name"
		}
		// P3: the driver version is part of what proves the install.
		return patchtypes.InventoryItem{Kind: "driver", ID: strings.ToLower(p.Driver.InfName), Name: p.Title, Version: p.Version}, ""
	case manifest.KindFirmware:
		if p.Firmware == nil || len(p.Firmware.Args) == 0 || p.Firmware.DetectID == "" {
			return patchtypes.InventoryItem{}, "firmware packages need a vendor command; this agent does not flash UEFI"
		}
		return patchtypes.InventoryItem{Kind: "firmware", ID: strings.ToLower(p.Firmware.DetectID), Name: p.Title, Version: p.Version}, ""
	case manifest.KindFeature:
		if p.Feature == nil || p.Feature.TargetBuild < 10240 || len(p.Feature.Args) == 0 {
			return patchtypes.InventoryItem{}, "feature upgrades need a target build and the setup payload's arguments"
		}
		return patchtypes.InventoryItem{
			Kind: "feature", ID: strconv.Itoa(p.Feature.TargetBuild), Name: p.Title,
			Version: strconv.Itoa(p.Feature.TargetUBR),
		}, ""
	default:
		return patchtypes.InventoryItem{}, ""
	}
}

// originalInfName is the INF name a driver package was published from, read
// from its driver store path (...\FileRepository\netrtwlan.inf_amd64_x\
// netrtwlan.inf). P1: the manifest names drivers by that original name,
// while Windows records the published name (oem12.inf) on the device.
func originalInfName(storePath string) string {
	if i := strings.LastIndexAny(storePath, `\/`); i >= 0 {
		storePath = storePath[i+1:]
	}
	name := strings.ToLower(strings.TrimSpace(storePath))
	// A driver store folder (netrtwlan.inf_amd64_1b2c...) names the same INF.
	if i := strings.Index(name, ".inf_"); i > 0 {
		name = name[:i+len(".inf")]
	}
	return name
}

// driverSet collects driver inventory: one item per INF name and version,
// in the shape channelInventory (and the simulator) uses.
type driverSet struct {
	items []patchtypes.InventoryItem
	seen  map[string]bool
}

func (d *driverSet) add(inf, version, name string) {
	inf, version = strings.ToLower(strings.TrimSpace(inf)), strings.TrimSpace(version)
	if inf == "" || version == "" {
		return
	}
	if d.seen == nil {
		d.seen = map[string]bool{}
	}
	if k := inf + "\x00" + version; !d.seen[k] {
		d.seen[k] = true
		d.items = append(d.items, patchtypes.InventoryItem{Kind: "driver", ID: inf, Name: name, Version: version})
	}
}

// Driver payload limits: a driver folder is a few MB to a few hundred MB
// (GPU drivers). The caps stop a hostile archive from filling the disk.
const (
	maxDriverFiles = 4096
	maxDriverBytes = 4 << 30
)

// stageDriverPackage lays the driver payload out in dir and returns the path
// of the INF pnputil should add. A real driver is the INF plus its .sys and
// .cat files, so the payload may be a zip of that folder; a bare INF (an
// INF-only driver) is copied to its name. The archive is already hash-checked
// against the signed ticket; pnputil checks the catalog signature itself.
func stageDriverPackage(file, dir, infName string) (string, error) {
	want := strings.ToLower(filepath.Base(strings.ReplaceAll(infName, `\`, "/")))
	if want == "" || want == "." || !strings.HasSuffix(want, ".inf") {
		return "", fmt.Errorf("driver inf name %q is not an .inf file", infName)
	}
	zr, err := zip.OpenReader(file)
	if err != nil {
		// Not a zip: the payload is the INF itself.
		inf := filepath.Join(dir, want)
		if err := copyFileSync(file, inf, 0o600); err != nil {
			return "", err
		}
		return inf, nil
	}
	defer zr.Close()
	if len(zr.File) > maxDriverFiles {
		return "", fmt.Errorf("driver archive has %d entries; the limit is %d", len(zr.File), maxDriverFiles)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	var total int64
	found := ""
	for _, f := range zr.File {
		name := filepath.FromSlash(strings.ReplaceAll(f.Name, `\`, "/"))
		dst := filepath.Join(root, name)
		if dst == root && f.FileInfo().IsDir() {
			continue // "./"
		}
		if !strings.HasPrefix(dst, root+string(filepath.Separator)) {
			return "", fmt.Errorf("driver archive entry %q escapes the folder", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return "", err
			}
			continue
		}
		if !f.Mode().IsRegular() {
			return "", fmt.Errorf("driver archive entry %q is not a regular file", f.Name)
		}
		n, err := extractZipFile(f, dst, maxDriverBytes-total)
		if err != nil {
			return "", err
		}
		total += n
		if strings.EqualFold(filepath.Base(dst), want) {
			if found != "" {
				return "", fmt.Errorf("driver archive holds more than one %s", want)
			}
			found = dst
		}
	}
	if found == "" {
		return "", fmt.Errorf("driver archive does not contain %s", want)
	}
	return found, nil
}

func extractZipFile(f *zip.File, dst string, budget int64) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(rc, budget+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if n > budget {
		return n, errors.New("driver archive is larger than the agent accepts")
	}
	return n, nil
}

// biosItems is the firmware inventory for one machine (P2): "bios" for any
// machine and "bios:<model>" for this model, both at the BIOS version.
func biosItems(version, vendor, model string) []patchtypes.InventoryItem {
	version, model = strings.TrimSpace(version), strings.ToLower(strings.TrimSpace(model))
	if version == "" {
		return nil
	}
	name := strings.TrimSpace(vendor + " BIOS")
	items := []patchtypes.InventoryItem{{Kind: "firmware", ID: "bios", Name: name, Version: version}}
	if model != "" {
		items = append(items, patchtypes.InventoryItem{Kind: "firmware", ID: "bios:" + model, Name: name, Version: version})
	}
	return items
}

// firmwareVersionIn finds detectID in a firmware inventory.
func firmwareVersionIn(items []patchtypes.InventoryItem, detectID string) (string, bool) {
	id := strings.ToLower(strings.TrimSpace(detectID))
	for _, it := range items {
		if it.Kind == "firmware" && it.ID == id {
			return it.Version, true
		}
	}
	return "", false
}
