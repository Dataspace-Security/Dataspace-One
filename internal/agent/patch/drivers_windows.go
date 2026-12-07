//go:build windows

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// P1: Windows driver inventory. Every device with a driver has a driver key
// under Control\Class\{class}\NNNN holding the INF it was installed from
// (InfPath) and the driver's version (DriverVersion). A third-party INF is
// recorded by its published name (oem12.inf); SetupGetInfDriverStoreLocationW
// maps that to the driver store copy, whose file name is the original INF
// name the manifest uses. No external command runs, so nothing can hang.
const driverClassKey = `SYSTEM\CurrentControlSet\Control\Class`

var procSetupGetInfDriverStoreLocationW = windows.NewLazySystemDLL("setupapi.dll").NewProc("SetupGetInfDriverStoreLocationW")

// driverInventory lists the drivers bound to devices on this machine. Best
// effort: a key that cannot be read is skipped.
func driverInventory() []patchtypes.InventoryItem {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, driverClassKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer root.Close()
	classes, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var set driverSet
	original := map[string]string{}
	for _, c := range classes {
		ck, err := registry.OpenKey(root, c, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		insts, _ := ck.ReadSubKeyNames(-1)
		for _, n := range insts {
			if len(n) != 4 || strings.Trim(n, "0123456789") != "" {
				continue // driver keys are 0000, 0001, ...; skip "Properties"
			}
			k, err := registry.OpenKey(ck, n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			inf, _, e1 := k.GetStringValue("InfPath")
			ver, _, e2 := k.GetStringValue("DriverVersion")
			desc, _, _ := k.GetStringValue("DriverDesc")
			k.Close()
			if e1 != nil || e2 != nil {
				continue
			}
			inf = strings.ToLower(strings.TrimSpace(inf))
			name, ok := original[inf]
			if !ok {
				name = inf
				if strings.HasPrefix(inf, "oem") {
					if p, err := driverStoreINF(inf); err == nil {
						name = originalInfName(p)
					}
				}
				original[inf] = name
			}
			set.add(name, ver, desc)
		}
		ck.Close()
	}
	return set.items
}

// driverStoreINF is the driver store path of a published INF (oem12.inf).
func driverStoreINF(published string) (string, error) {
	if err := procSetupGetInfDriverStoreLocationW.Find(); err != nil {
		return "", err
	}
	name, err := windows.UTF16PtrFromString(published)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_PATH)
	for range 2 {
		var need uint32
		r, _, e := procSetupGetInfDriverStoreLocationW.Call(uintptr(unsafe.Pointer(name)), 0, 0,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&need)))
		if r != 0 {
			return windows.UTF16ToString(buf), nil
		}
		if e == windows.ERROR_INSUFFICIENT_BUFFER && int(need) > len(buf) {
			buf = make([]uint16, need)
			continue
		}
		return "", e
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
}

// exitNoDeviceUpdated: pnputil /add-driver /install added the package to the
// driver store but no device on this machine took it (ERROR_NO_MORE_ITEMS).
const exitNoDeviceUpdated = 259

// installDriver adds the INF to the driver store and installs it on the
// devices it matches. The payload (a bare INF, or a zip of the driver folder
// with its .sys and .cat files) is laid out in a private folder first, since
// pnputil reads the INF by name and finds its files beside it.
func installDriver(ctx context.Context, sys string, p manifest.Package, file string) Result {
	if _, why := channelInventory(p); why != "" {
		return Result{State: "failed", ExitCode: -1, Detail: why}
	}
	dir, err := os.MkdirTemp(filepath.Dir(file), "driver-")
	if err != nil {
		return Result{State: "failed", ExitCode: -1, Detail: "could not prepare the driver folder: " + err.Error()}
	}
	defer os.RemoveAll(dir)
	inf, err := stageDriverPackage(file, dir, p.Driver.InfName)
	if err != nil {
		return Result{State: "failed", ExitCode: -1, Detail: "could not prepare the driver: " + err.Error()}
	}
	code, res := runInstaller(ctx, filepath.Join(sys, "pnputil.exe"), "/add-driver", inf, "/install")
	if res != nil {
		return *res
	}
	if code == exitNoDeviceUpdated {
		// P10: no device here uses this driver (or one already has a newer
		// one). Not a failure, and no retry is used.
		return Result{State: "not_applicable", ExitCode: code, Detail: "pnputil added the driver but no device on this machine uses it"}
	}
	return classifyInstall(p.Kind, code)
}
