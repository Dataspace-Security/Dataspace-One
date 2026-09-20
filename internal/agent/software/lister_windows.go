//go:build windows

package software

import (
	"golang.org/x/sys/windows/registry"
)

// uninstallKey is one of the three registry locations Windows installers
// register an "Add or Remove Programs" entry under.
type uninstallKey struct {
	hive   registry.Key
	path   string
	access uint32
}

// uninstallKeys covers 64-bit machine-wide installs, 32-bit machine-wide
// installs redirected under WOW6432Node, and per-user installs. All three are
// real and distinct: a 32-bit application on a 64-bit machine is invisible
// under the 64-bit key, and a per-user install (increasingly common for
// browsers and dev tools) is invisible under HKLM at all.
func uninstallKeys() []uninstallKey {
	const path = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	return []uninstallKey{
		{registry.LOCAL_MACHINE, path, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, registry.WOW64_64KEY},
		{registry.CURRENT_USER, path, 0},
	}
}

// DefaultLister enumerates installed software from the registry's standard
// Uninstall keys -- the same source "Add or Remove Programs" itself reads.
//
// Compiled and vetted for windows/amd64 and windows/386 on every make lint;
// not executed on real Windows, the same verification status as the rest of
// this agent's Windows-native code (see docs/AGENT.md#verification-status).
// Failure is bounded the same way the USB device-stack walk's is: a key that
// will not open, or an entry with no readable DisplayName, is skipped, never
// fatal to the rest of the list.
func DefaultLister() Lister { return registryLister{} }

type registryLister struct{}

func (registryLister) List() ([]Item, error) {
	var items []Item
	seen := make(map[string]bool)

	for _, uk := range uninstallKeys() {
		key, err := registry.OpenKey(uk.hive, uk.path, registry.ENUMERATE_SUB_KEYS|uk.access)
		if err != nil {
			// Missing or unreadable is ordinary, not a failure worth stopping
			// for: WOW6432Node does not exist on 32-bit Windows, and a
			// hardened build can restrict registry read access.
			continue
		}

		names, err := key.ReadSubKeyNames(-1)
		key.Close()
		if err != nil {
			continue
		}

		for _, name := range names {
			item, ok := readEntry(uk.hive, uk.path+`\`+name, uk.access)
			if !ok {
				continue
			}
			// De-duplicated on (name, version): the same 64-bit application
			// can legitimately appear once under HKLM and, for a per-user
			// component, again under HKCU, and a fleet inventory gains
			// nothing from counting it twice on one device.
			dedupeKey := item.Name + "\x00" + item.Version
			if seen[dedupeKey] {
				continue
			}
			seen[dedupeKey] = true
			items = append(items, item)
		}
	}

	return items, nil
}

// readEntry reads one Uninstall subkey. false means skip: no DisplayName, or
// SystemComponent is set, which is how Windows itself marks an entry that is
// a component of something else (a redistributable, a driver package) rather
// than an application a user would recognise as installed.
func readEntry(hive registry.Key, path string, access uint32) (Item, bool) {
	key, err := registry.OpenKey(hive, path, registry.QUERY_VALUE|access)
	if err != nil {
		return Item{}, false
	}
	defer key.Close()

	name, _, err := key.GetStringValue("DisplayName")
	if err != nil || name == "" {
		return Item{}, false
	}

	if v, _, err := key.GetIntegerValue("SystemComponent"); err == nil && v == 1 {
		return Item{}, false
	}

	version, _, _ := key.GetStringValue("DisplayVersion")
	publisher, _, _ := key.GetStringValue("Publisher")

	return Item{Name: name, Version: version, Publisher: publisher}, true
}
