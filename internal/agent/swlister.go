package agent

import (
	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/agent/software"
)

// inventorySource is the part of the patch platform the software reporter
// needs: the package list the platform already reads for patching.
type inventorySource interface {
	Inventory() ([]patchtypes.InventoryItem, bool, error)
}

// platformLister lists installed software from the patch platform's own
// inventory (dpkg, rpm, apk, pacman, snap, flatpak on Linux; apps on macOS).
// software.DefaultLister enumerates only Windows; on every other OS it
// reported nothing, so a Linux device showed an empty Software tab and was
// "not reporting" for patch compliance.
type platformLister struct{ src inventorySource }

func (l platformLister) List() ([]software.Item, error) {
	inv, _, err := l.src.Inventory()
	if err != nil {
		return nil, err
	}
	items := make([]software.Item, 0, len(inv))
	for _, it := range inv {
		name := it.Name
		if name == "" {
			name = it.ID
		}
		if name == "" {
			continue
		}
		items = append(items, software.Item{Name: name, Version: it.Version, Publisher: it.Source})
	}
	return items, nil
}

// softwareLister picks the lister for this OS: the native Windows lister on
// Windows, the patch platform's inventory elsewhere when one was built.
func softwareLister(goos string, src inventorySource) software.Lister {
	if goos == "windows" || src == nil {
		return software.DefaultLister()
	}
	return platformLister{src: src}
}
