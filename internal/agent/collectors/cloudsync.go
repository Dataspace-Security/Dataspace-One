package collectors

import (
	"context"
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// Cloud-sync folders: OneDrive, Google Drive for desktop, Dropbox and iCloud
// Drive.
//
// A file saved into one of these folders is a file the sync client will
// upload, so it is reported on the cloud_sync channel -- destination kind
// "external", the provider's host as the destination -- rather than as a
// write to the local disk. The roots are read from each client's own
// configuration, never guessed from a folder name alone where the client
// says where it put them:
//
//   - OneDrive on Windows: HKCU\Software\Microsoft\OneDrive\Accounts\<key>,
//     whose UserFolder is the root. "Personal" is a personal Microsoft
//     account; "Business1", "Business2"... are work or school accounts, and
//     their UserEmail's domain is the account domain the corporate domains
//     are compared against.
//   - Google Drive for desktop on Windows: the DriveFS key's
//     PerAccountPreferences, whose mount_point_path is the drive letter
//     (G: when it names none).
//   - Dropbox everywhere: info.json, which names the personal and the
//     business (team) folder.
//   - macOS: ~/Library/CloudStorage, where OneDrive, Google Drive and
//     Dropbox put their File Provider folders, named by the client
//     ("OneDrive-Personal", "OneDrive-<organisation>",
//     "GoogleDrive-<address>", "Dropbox"); iCloud Drive at
//     ~/Library/Mobile Documents/com~apple~CloudDocs.
//   - iCloud for Windows: <profile>\iCloudDrive.
//
// The parsers below are pure -- bytes, strings and maps in, roots out -- so
// they are tested with fixtures on every platform; the per-OS files only
// find the bytes (cloudsync_windows.go, cloudsync_other.go).
//
// What this does not see: a file uploaded through the client's own
// "share" or web upload rather than saved into the folder (the browser
// extension sees a web upload), a sync client this does not know (Box,
// pCloud, MEGA, Nextcloud), and files the client downloads into the folder
// from the cloud, which read as writes too and are inspected like one.

// Providers, as reported in an event's destination.
const (
	ProviderOneDrive    = "onedrive"
	ProviderGoogleDrive = "google_drive"
	ProviderDropbox     = "dropbox"
	ProviderICloud      = "icloud"
)

// providerHosts are the hosts a provider's events name as their destination
// when the client's configuration gives nothing more exact: what a policy's
// destination.domains matches ("block restricted files to dropbox.com").
var providerHosts = map[string]string{
	ProviderOneDrive:    "onedrive.live.com",
	ProviderGoogleDrive: "drive.google.com",
	ProviderDropbox:     "dropbox.com",
	ProviderICloud:      "icloud.com",
}

// SyncRoot is one folder a sync client uploads.
type SyncRoot struct {
	Provider string
	Path     string
	// Host is the destination host: the provider's, or for OneDrive for
	// Business the tenant's own SharePoint host.
	Host string
	// Account is policy.AccountPersonal or policy.AccountCorporate when the
	// client's own configuration says which kind of account it is, else "".
	Account string
	// AccountDomain is the signed-in account's email domain when the
	// configuration names it -- the domain only, never the address.
	AccountDomain string
	// Consumer says the account can only be a personal one (a personal
	// Microsoft account, an Apple ID).
	Consumer bool
}

// destination is how an event names the root.
func (r SyncRoot) destination() collector.Destination {
	return collector.Destination{
		Kind:            "external",
		Domain:          r.Host,
		Path:            r.Path,
		Account:         r.Account,
		AccountDomain:   r.AccountDomain,
		AccountConsumer: r.Consumer,
	}
}

// --- Dropbox ----------------------------------------------------------------

// ParseDropboxInfo reads Dropbox's info.json: {"personal": {"path": ...},
// "business": {"path": ...}}. The business folder is a team (work) account.
func ParseDropboxInfo(data []byte) []SyncRoot {
	var info map[string]struct {
		Path string `json:"path"`
	}
	if json.Unmarshal(data, &info) != nil {
		return nil
	}
	var out []SyncRoot
	for _, key := range []string{"personal", "business"} {
		entry, ok := info[key]
		if !ok || strings.TrimSpace(entry.Path) == "" {
			continue
		}
		root := SyncRoot{Provider: ProviderDropbox, Path: entry.Path, Host: providerHosts[ProviderDropbox]}
		if key == "business" {
			root.Account = policy.AccountCorporate
		} else {
			root.Account = policy.AccountPersonal
		}
		out = append(out, root)
	}
	return out
}

// --- OneDrive ---------------------------------------------------------------

// oneDriveBusinessKey is how OneDrive names its work-or-school accounts.
var oneDriveBusinessKey = regexp.MustCompile(`(?i)^business[0-9]+$`)

// OneDriveRoots reads OneDrive's account keys: account key name ->
// value name -> value, as found under
// HKCU\Software\Microsoft\OneDrive\Accounts (UserFolder, UserEmail,
// ServiceEndpointUri). A key with no UserFolder is an account that is not
// syncing on this machine.
func OneDriveRoots(accounts map[string]map[string]string) []SyncRoot {
	keys := make([]string, 0, len(accounts))
	for k := range accounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []SyncRoot
	for _, key := range keys {
		values := accounts[key]
		folder := strings.TrimSpace(values["UserFolder"])
		if folder == "" {
			continue
		}
		root := SyncRoot{Provider: ProviderOneDrive, Path: folder, Host: providerHosts[ProviderOneDrive]}
		switch {
		case strings.EqualFold(key, "Personal"):
			root.Account, root.Consumer = policy.AccountPersonal, true
		case oneDriveBusinessKey.MatchString(key):
			root.Account = policy.AccountCorporate
			root.AccountDomain = emailDomain(values["UserEmail"])
			if host := hostOfURL(values["ServiceEndpointUri"]); host != "" {
				root.Host = host
			} else {
				root.Host = "sharepoint.com"
			}
		default:
			// Not an account kind OneDrive documents; still a folder it syncs.
		}
		out = append(out, root)
	}
	return out
}

// --- Google Drive for desktop ------------------------------------------------

// ParseDriveFSPreferences reads Google Drive for desktop's
// PerAccountPreferences value (JSON) and returns each account's mount point
// as a root: {"per_account_preferences": [{"key": "<id>", "value":
// {"mount_point_path": "G"}}]}. A bare drive letter becomes "G:\". An
// account that names no mount point mounts at G:, Drive's default.
func ParseDriveFSPreferences(raw string) []SyncRoot {
	var prefs struct {
		Accounts []struct {
			Value struct {
				MountPoint string `json:"mount_point_path"`
			} `json:"value"`
		} `json:"per_account_preferences"`
	}
	if json.Unmarshal([]byte(raw), &prefs) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []SyncRoot
	for _, a := range prefs.Accounts {
		mount := strings.TrimSpace(a.Value.MountPoint)
		if mount == "" {
			mount = "G"
		}
		if len(mount) == 1 || (len(mount) == 2 && mount[1] == ':') {
			mount = strings.ToUpper(mount[:1]) + `:\`
		}
		if seen[mount] {
			continue
		}
		seen[mount] = true
		out = append(out, SyncRoot{Provider: ProviderGoogleDrive, Path: mount, Host: providerHosts[ProviderGoogleDrive]})
	}
	return out
}

// --- macOS File Provider folders ---------------------------------------------

// CloudStorageRoot classifies one entry of macOS's ~/Library/CloudStorage,
// where OneDrive, Google Drive and Dropbox keep their folders, by the name
// the client gave it.
func CloudStorageRoot(dir, name string) (SyncRoot, bool) {
	path := filepath.Join(dir, name)
	switch {
	case name == "OneDrive-Personal":
		return SyncRoot{Provider: ProviderOneDrive, Path: path, Host: providerHosts[ProviderOneDrive],
			Account: policy.AccountPersonal, Consumer: true}, true
	case strings.HasPrefix(name, "OneDrive-"):
		// "OneDrive-<organisation>" and "OneDrive-SharedLibraries-<organisation>":
		// work or school.
		return SyncRoot{Provider: ProviderOneDrive, Path: path, Host: "sharepoint.com",
			Account: policy.AccountCorporate}, true
	case strings.HasPrefix(name, "GoogleDrive-"):
		// "GoogleDrive-<address>": the account's domain decides personal or
		// corporate against the tenant's corporate domains.
		return SyncRoot{Provider: ProviderGoogleDrive, Path: path, Host: providerHosts[ProviderGoogleDrive],
			AccountDomain: emailDomain(strings.TrimPrefix(name, "GoogleDrive-"))}, true
	case name == "Dropbox" || strings.HasPrefix(name, "Dropbox-"):
		return SyncRoot{Provider: ProviderDropbox, Path: path, Host: providerHosts[ProviderDropbox]}, true
	}
	return SyncRoot{}, false
}

// ICloudRoot is iCloud Drive's folder. An Apple ID is a personal account.
func ICloudRoot(path string) SyncRoot {
	return SyncRoot{Provider: ProviderICloud, Path: path, Host: providerHosts[ProviderICloud],
		Account: policy.AccountPersonal, Consumer: true}
}

func emailDomain(address string) string {
	_, domain, ok := strings.Cut(strings.TrimSpace(address), "@")
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}

func hostOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// dedupeRoots drops a root inside another root, and any exact repeat, so one
// write is never reported twice.
func dedupeRoots(roots []SyncRoot) []SyncRoot {
	sort.SliceStable(roots, func(i, j int) bool { return len(roots[i].Path) < len(roots[j].Path) })
	var out []SyncRoot
	for _, r := range roots {
		if r.Path == "" {
			continue
		}
		covered := false
		for _, kept := range out {
			if underRoot(r.Path, kept.Path) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, r)
		}
	}
	return out
}

// underRoot reports whether path is root or inside it, case-insensitively
// (Windows and macOS file systems are, by default).
func underRoot(path, root string) bool {
	p := strings.ToLower(filepath.Clean(path))
	r := strings.ToLower(filepath.Clean(root))
	if p == r {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(r, sep) {
		r += sep
	}
	return strings.HasPrefix(p, r)
}

// --- The collector ------------------------------------------------------------

// activeSyncRoots is what the cloud-sync collector is watching now, read by
// the file collector so a write inside a sync folder is reported once, as
// cloud_sync, and not a second time as a file write.
var activeSyncRoots atomic.Pointer[[]string]

// InSyncRoot reports whether path is inside a folder the cloud-sync collector
// is watching.
func InSyncRoot(path string) bool {
	roots := activeSyncRoots.Load()
	if roots == nil {
		return false
	}
	for _, r := range *roots {
		if underRoot(path, r) {
			return true
		}
	}
	return false
}

// syncRediscoverEvery is how often the roots are read again: a person signs
// in to OneDrive, or a second user logs on, without the agent restarting.
const syncRediscoverEvery = 5 * time.Minute

// CloudSyncCollector watches the sync clients' folders.
type CloudSyncCollector struct {
	actor    func() collector.Actor
	discover func() []SyncRoot
	every    time.Duration
}

// NewCloudSyncCollector watches the roots the platform's sync clients report.
func NewCloudSyncCollector(actor func() collector.Actor) *CloudSyncCollector {
	if actor == nil {
		actor = func() collector.Actor { return collector.Actor{} }
	}
	return &CloudSyncCollector{actor: actor, discover: DiscoverSyncRoots, every: syncRediscoverEvery}
}

func (c *CloudSyncCollector) Name() string { return "cloud_sync" }

// Run watches every root, rediscovering them on a timer. A root that
// disappears (an account signed out) stops being watched; a new one starts.
func (c *CloudSyncCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	var mu sync.Mutex
	watching := map[string]context.CancelFunc{}
	defer func() {
		mu.Lock()
		for _, cancel := range watching {
			cancel()
		}
		mu.Unlock()
		activeSyncRoots.Store(nil)
	}()

	refresh := func() {
		roots := dedupeRoots(safeDiscover(c.discover))
		present := map[string]bool{}
		paths := make([]string, 0, len(roots))
		mu.Lock()
		defer mu.Unlock()
		for _, r := range roots {
			present[r.Path] = true
			paths = append(paths, r.Path)
			if _, ok := watching[r.Path]; ok {
				continue
			}
			wctx, cancel := context.WithCancel(ctx)
			watching[r.Path] = cancel
			go func(r SyncRoot) {
				defer func() { _ = recover() }()
				_ = watchDirectory(wctx, r.Path, out, collector.ChannelCloudSync, r.destination(), c.actor)
			}(r)
		}
		for path, cancel := range watching {
			if !present[path] {
				cancel()
				delete(watching, path)
			}
		}
		activeSyncRoots.Store(&paths)
	}

	refresh()
	every := c.every
	if every <= 0 {
		every = syncRediscoverEvery
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			refresh()
		}
	}
}

// safeDiscover runs discovery without letting a panic in one client's
// configuration reader take the collector down.
func safeDiscover(discover func() []SyncRoot) (roots []SyncRoot) {
	defer func() {
		if recover() != nil {
			roots = nil
		}
	}()
	return discover()
}
