package browserinstall

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Windows: the native host is a registry key whose default value is the path
// of a manifest file, and the force-install policy is a key of numbered
// string values. Compiled and tested everywhere against a fake Registry; the
// real one is in registry_windows.go.

// Hive is the registry root a key is under.
type Hive int

const (
	LocalMachine Hive = iota // HKLM
	CurrentUser              // HKCU
)

func (h Hive) String() string {
	if h == CurrentUser {
		return "HKCU"
	}
	return "HKLM"
}

// ErrNotExist is what a Registry returns for a key or value that is not there.
var ErrNotExist = errors.New("browserinstall: registry key does not exist")

// Registry is the part of the Windows registry an install uses. String
// values only: everything written here is REG_SZ.
type Registry interface {
	// Values returns a key's string values by name ("" is the default
	// value), or ErrNotExist.
	Values(h Hive, key string) (map[string]string, error)
	// SubKeys names a key's subkeys, or ErrNotExist.
	SubKeys(h Hive, key string) ([]string, error)
	// SetString creates the key if needed and sets a value.
	SetString(h Hive, key, name, value string) error
	// DeleteValue removes one value; nil when it is not there.
	DeleteValue(h Hive, key, name string) error
	// DeleteKey removes a key with no subkeys; nil when it is not there.
	DeleteKey(h Hive, key string) error
}

// HostKeys is the registry key, per browser, that registers our native host.
// The same paths are read under HKLM (machine) and HKCU (user).
func HostKeys() map[Browser]string {
	return map[Browser]string{
		Chrome:   `SOFTWARE\Google\Chrome\NativeMessagingHosts\` + HostName,
		Edge:     `SOFTWARE\Microsoft\Edge\NativeMessagingHosts\` + HostName,
		Chromium: `SOFTWARE\Chromium\NativeMessagingHosts\` + HostName,
		Brave:    `SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts\` + HostName,
	}
}

// PolicyKeys is the ExtensionInstallForcelist key per browser, under HKLM.
// Brave and Chromium are left out: their policy keys exist, but the brief is
// Chrome and Edge, and an extension force-installed into a browser nobody
// manages is a surprise rather than coverage.
func PolicyKeys() map[Browser]string {
	return map[Browser]string{
		Chrome: `SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`,
		Edge:   `SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist`,
	}
}

func hiveFor(s Scope) Hive {
	if s == User {
		return CurrentUser
	}
	return LocalMachine
}

// ManifestPath is where the native host manifest is written on Windows.
func ManifestPath(o Options) string { return joinFor("windows", o.ManifestDir, HostName+".json") }

// listSlots reads a list policy the way Chrome does: values "1", "2", ...
// up to the first missing number. A value after a gap is not read by the
// browser, so it is not counted as present.
func listSlots(vals map[string]string) []string {
	var out []string
	for i := 1; ; i++ {
		v, ok := vals[strconv.Itoa(i)]
		if !ok {
			return out
		}
		out = append(out, v)
	}
}

// ForcelistChange is what installing does to one ExtensionInstallForcelist
// key: set Slot to Value, or nothing when Slot is "".
type ForcelistChange struct {
	Slot  string
	Value string
}

// PlanForcelist decides where our entry goes in a key holding vals.
//
//   - An entry for our extension already in the list is updated in place
//     when its URL differs (the server moved), and left alone when it does
//     not. Never a second entry.
//   - Otherwise the entry goes in the first free numbered slot. Chrome reads
//     "1", "2", ... and stops at the first gap, so the first free slot is the
//     only one it is certain to read. Nobody else's entry is overwritten.
func PlanForcelist(vals map[string]string, entry string) ForcelistChange {
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return slotLess(names[i], names[j]) })
	for _, n := range names {
		if isOurEntry(vals[n]) {
			if vals[n] == entry {
				return ForcelistChange{}
			}
			return ForcelistChange{Slot: n, Value: entry}
		}
	}
	for i := 1; ; i++ {
		if _, taken := vals[strconv.Itoa(i)]; !taken {
			return ForcelistChange{Slot: strconv.Itoa(i), Value: entry}
		}
	}
}

func slotLess(a, b string) bool {
	x, errA := strconv.Atoi(a)
	y, errB := strconv.Atoi(b)
	if errA == nil && errB == nil {
		return x < y
	}
	if (errA == nil) != (errB == nil) {
		return errA == nil
	}
	return a < b
}

// ForcelistRemoval is what uninstalling does to one key: delete Delete, then
// move each value in Moves from its old slot to the new one, so the numbers
// stay contiguous and Chrome keeps reading entries that came after ours.
type ForcelistRemoval struct {
	Delete []string
	Moves  [][2]string // {from, to}
}

// PlanForcelistRemoval removes every entry naming our extension and closes
// the gaps that leaves. Other entries keep their order and their values; only
// their slot numbers can go down.
func PlanForcelistRemoval(vals map[string]string) ForcelistRemoval {
	var r ForcelistRemoval
	run := len(listSlots(vals)) // "1".."run" is what Chrome reads
	next := 1
	for i := 1; i <= run; i++ {
		n := strconv.Itoa(i)
		if isOurEntry(vals[n]) {
			r.Delete = append(r.Delete, n)
			continue
		}
		if i != next {
			r.Moves = append(r.Moves, [2]string{n, strconv.Itoa(next)})
		}
		next++
	}
	// Past a gap someone else left, and under names that are not numbers:
	// Chrome reads none of these. Ours still go; nothing else is moved, since
	// closing that gap would switch on entries an administrator has off.
	for n, v := range vals {
		i, err := strconv.Atoi(n)
		inRun := err == nil && strconv.Itoa(i) == n && i >= 1 && i <= run
		if !inRun && isOurEntry(v) {
			r.Delete = append(r.Delete, n)
		}
	}
	sort.Slice(r.Delete, func(i, j int) bool { return slotLess(r.Delete[i], r.Delete[j]) })
	return r
}

func installWindows(env Env, o Options) (Report, error) {
	var r Report
	if env.Registry == nil {
		return r, errors.New("browserinstall: no registry")
	}
	hive := hiveFor(o.Scope)

	if env.Files.Exists(o.HostPath) {
		mp := ManifestPath(o)
		body := NativeHostManifest(o.HostPath)
		if cur, err := env.Files.ReadFile(mp); err != nil || string(cur) != string(body) {
			if err := env.Files.WriteFile(mp, body); err != nil {
				return r, fmt.Errorf("browserinstall: write %s: %w", mp, err)
			}
		}
		keys := HostKeys()
		for _, b := range sortedKeys(keys) {
			if err := env.Registry.SetString(hive, keys[b], "", mp); err != nil {
				return r, fmt.Errorf("browserinstall: %s\\%s: %w", hive, keys[b], err)
			}
			r.NativeHost = append(r.NativeHost, b)
		}
	} else {
		r.note("%s is not installed beside the agent, so the native host was not registered: "+
			"the extension cannot reach the agent and lets everything through", o.HostPath)
	}

	switch {
	case o.Scope == User:
		r.note("a per-user install cannot write browser policy: the extension itself has to come " +
			"from the administrator's policy (group policy, Intune) or a store listing")
		return r, nil
	case o.UpdateURL == "":
		r.note("no extension update URL was given (-extension-update-url), so no force-install policy was written")
		return r, nil
	}
	entry := ForcelistEntry(o.UpdateURL)
	keys := PolicyKeys()
	for _, b := range sortedKeys(keys) {
		vals, err := env.Registry.Values(LocalMachine, keys[b])
		if errors.Is(err, ErrNotExist) {
			vals, err = map[string]string{}, nil
		}
		if err != nil {
			return r, fmt.Errorf("browserinstall: read HKLM\\%s: %w", keys[b], err)
		}
		if c := PlanForcelist(vals, entry); c.Slot != "" {
			if err := env.Registry.SetString(LocalMachine, keys[b], c.Slot, c.Value); err != nil {
				return r, fmt.Errorf("browserinstall: HKLM\\%s\\%s: %w", keys[b], c.Slot, err)
			}
		}
		r.Policy = append(r.Policy, b)
	}
	if env.Managed != nil {
		if managed, err := env.Managed(); err == nil && !managed {
			r.note("this machine is not joined to a domain or Entra ID, enrolled in MDM, or in Chrome " +
				"Browser Cloud Management: Chrome and Edge ignore a force-install from outside their " +
				"stores here, so the policy is written but the extension will not be installed. " +
				"Enrol the machine, or use the store listing once it is published")
		}
	}
	return r, nil
}

func uninstallWindows(env Env, o Options) error {
	if env.Registry == nil {
		return errors.New("browserinstall: no registry")
	}
	var errs []string
	hive := hiveFor(o.Scope)
	mp := ManifestPath(o)
	for _, key := range HostKeys() {
		vals, err := env.Registry.Values(hive, key)
		if errors.Is(err, ErrNotExist) {
			continue
		}
		// Ours when it points at our manifest, or at a manifest for our host
		// and extension (the GPO script writes the same thing).
		if err == nil && !strings.EqualFold(vals[""], mp) {
			if raw, rerr := env.Files.ReadFile(vals[""]); rerr != nil {
				continue
			} else if _, ours := isOurHostManifest(raw); !ours {
				continue
			}
		}
		if err := env.Registry.DeleteKey(hive, key); err != nil {
			errs = append(errs, fmt.Sprintf("%s\\%s: %v", hive, key, err))
		}
	}
	if err := env.Files.Remove(mp); err != nil {
		errs = append(errs, err.Error())
	}

	if o.Scope == System {
		for _, key := range PolicyKeys() {
			vals, err := env.Registry.Values(LocalMachine, key)
			if errors.Is(err, ErrNotExist) {
				continue
			}
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			plan := PlanForcelistRemoval(vals)
			for _, n := range plan.Delete {
				if err := env.Registry.DeleteValue(LocalMachine, key, n); err != nil {
					errs = append(errs, err.Error())
				}
			}
			for _, m := range plan.Moves {
				if err := env.Registry.SetString(LocalMachine, key, m[1], vals[m[0]]); err != nil {
					errs = append(errs, err.Error())
					break
				}
				if err := env.Registry.DeleteValue(LocalMachine, key, m[0]); err != nil {
					errs = append(errs, err.Error())
					break
				}
			}
			if len(plan.Delete) > 0 && len(plan.Delete) == len(vals) {
				_ = env.Registry.DeleteKey(LocalMachine, key)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("browserinstall: %s", strings.Join(errs, "; "))
	}
	return nil
}

// Entra ID join and MDM enrolment, read from the registry. Domain join is not
// in the registry in a form worth trusting and is read with
// NetGetJoinInformation in managed_windows.go.
const (
	cloudJoinKey   = `SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo`
	enrollmentsKey = `SOFTWARE\Microsoft\Enrollments`
	// mdmProvider is the ProviderID an MDM enrolment (Intune and other
	// OMA-DM servers) records.
	mdmProvider    = "MS DM Server"
	cbcmPolicyKey  = `SOFTWARE\Policies\Google\Chrome`
	cbcmTokenValue = "CloudManagementEnrollmentToken"
)

// ManagedByRegistry reports Entra ID join, MDM enrolment, or Chrome Browser
// Cloud Management enrolment.
func ManagedByRegistry(reg Registry) bool {
	if subs, err := reg.SubKeys(LocalMachine, cloudJoinKey); err == nil && len(subs) > 0 {
		return true
	}
	if subs, err := reg.SubKeys(LocalMachine, enrollmentsKey); err == nil {
		for _, s := range subs {
			if vals, err := reg.Values(LocalMachine, enrollmentsKey+`\`+s); err == nil &&
				strings.EqualFold(vals["ProviderID"], mdmProvider) {
				return true
			}
		}
	}
	if vals, err := reg.Values(LocalMachine, cbcmPolicyKey); err == nil && vals[cbcmTokenValue] != "" {
		return true
	}
	return false
}
