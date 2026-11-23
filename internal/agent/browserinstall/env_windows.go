//go:build windows

package browserinstall

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The real registry, and whether this machine is managed.
//
// # Verification status
//
// Compiled for windows on every build and never executed: there is no Windows
// machine here. What is written where is decided in windows.go and tested
// against a fake; this file is the handful of registry calls that carry it
// out. See docs/AGENT.md#verification-status.

// DefaultEnv is this machine.
func DefaultEnv() Env {
	reg := winRegistry{}
	return Env{
		Files:    RootFS{},
		Registry: reg,
		Managed: func() (bool, error) {
			if domainJoined() {
				return true, nil
			}
			return ManagedByRegistry(reg), nil
		},
	}
}

// domainJoined reports an Active Directory domain join.
func domainJoined() bool {
	var name *uint16
	var status uint32
	if err := windows.NetGetJoinInformation(nil, &name, &status); err != nil {
		return false
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	return status == windows.NetSetupDomainName
}

type winRegistry struct{}

func root(h Hive) registry.Key {
	if h == CurrentUser {
		return registry.CURRENT_USER
	}
	return registry.LOCAL_MACHINE
}

func notExist(err error) error {
	if errors.Is(err, registry.ErrNotExist) {
		return ErrNotExist
	}
	return err
}

func (winRegistry) Values(h Hive, key string) (map[string]string, error) {
	k, err := registry.OpenKey(root(h), key, registry.QUERY_VALUE)
	if err != nil {
		return nil, notExist(err)
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, n := range names {
		if v, _, err := k.GetStringValue(n); err == nil {
			out[n] = v
		}
	}
	// The default value is not always listed by name.
	if _, ok := out[""]; !ok {
		if v, _, err := k.GetStringValue(""); err == nil {
			out[""] = v
		}
	}
	return out, nil
}

func (winRegistry) SubKeys(h Hive, key string) ([]string, error) {
	k, err := registry.OpenKey(root(h), key, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, notExist(err)
	}
	defer k.Close()
	return k.ReadSubKeyNames(-1)
}

func (winRegistry) SetString(h Hive, key, name, value string) error {
	k, _, err := registry.CreateKey(root(h), key, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}

func (winRegistry) DeleteValue(h Hive, key, name string) error {
	k, err := registry.OpenKey(root(h), key, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (winRegistry) DeleteKey(h Hive, key string) error {
	if err := registry.DeleteKey(root(h), key); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}
