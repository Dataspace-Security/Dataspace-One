package collectors

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "cloudsync", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDropboxInfoNamesPersonalAndBusinessFolders(t *testing.T) {
	got := ParseDropboxInfo(fixture(t, "dropbox_info.json"))
	want := []SyncRoot{
		{Provider: ProviderDropbox, Path: "/Users/asha/Dropbox", Host: "dropbox.com", Account: policy.AccountPersonal},
		{Provider: ProviderDropbox, Path: "/Users/asha/Dropbox (Bank Ltd)", Host: "dropbox.com", Account: policy.AccountCorporate},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got := ParseDropboxInfo([]byte("not json")); got != nil {
		t.Errorf("garbage: %+v", got)
	}
}

func TestOneDriveAccountKeysMapToTheAccountKind(t *testing.T) {
	var accounts map[string]map[string]string
	if err := json.Unmarshal(fixture(t, "onedrive_accounts.json"), &accounts); err != nil {
		t.Fatal(err)
	}
	got := OneDriveRoots(accounts)
	want := []SyncRoot{
		{Provider: ProviderOneDrive, Path: `C:\Users\asha\OneDrive - Bank Ltd`, Host: "bankltd-my.sharepoint.com",
			Account: policy.AccountCorporate, AccountDomain: "bank.example"},
		{Provider: ProviderOneDrive, Path: `C:\Users\asha\OneDrive`, Host: "onedrive.live.com",
			Account: policy.AccountPersonal, Consumer: true},
	}
	// Business2 has no UserFolder: signed in, not syncing here.
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	// Only the domain of the account is kept, never the address.
	for _, r := range got {
		if r.AccountDomain != "" && filepath.Base(r.AccountDomain) != r.AccountDomain {
			t.Errorf("account domain %q", r.AccountDomain)
		}
	}
}

func TestDriveFSPreferencesGiveTheMountPoints(t *testing.T) {
	got := ParseDriveFSPreferences(string(fixture(t, "drivefs_preferences.json")))
	want := []SyncRoot{
		{Provider: ProviderGoogleDrive, Path: `H:\`, Host: "drive.google.com"},
		{Provider: ProviderGoogleDrive, Path: `G:\`, Host: "drive.google.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestMacCloudStorageFoldersAreClassifiedByTheirClientsNames(t *testing.T) {
	dir := "/Users/asha/Library/CloudStorage"
	for name, want := range map[string]SyncRoot{
		"OneDrive-Personal":                 {Provider: ProviderOneDrive, Account: policy.AccountPersonal, Consumer: true, Host: "onedrive.live.com"},
		"OneDrive-Bank Ltd":                 {Provider: ProviderOneDrive, Account: policy.AccountCorporate, Host: "sharepoint.com"},
		"OneDrive-SharedLibraries-Bank Ltd": {Provider: ProviderOneDrive, Account: policy.AccountCorporate, Host: "sharepoint.com"},
		"GoogleDrive-asha@bank.example":     {Provider: ProviderGoogleDrive, AccountDomain: "bank.example", Host: "drive.google.com"},
		"Dropbox":                           {Provider: ProviderDropbox, Host: "dropbox.com"},
	} {
		got, ok := CloudStorageRoot(dir, name)
		want.Path = filepath.Join(dir, name)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v (%v), want %+v", name, got, ok, want)
		}
	}
	if _, ok := CloudStorageRoot(dir, "Box-Box"); ok {
		t.Error("an unknown client was classified")
	}
}

func TestNestedRootsAreWatchedOnce(t *testing.T) {
	a := filepath.Join(string(filepath.Separator), "u", "OneDrive")
	got := dedupeRoots([]SyncRoot{{Path: filepath.Join(a, "Documents")}, {Path: a}, {Path: a}, {Path: ""}})
	if len(got) != 1 || got[0].Path != a {
		t.Errorf("got %+v", got)
	}
	if !underRoot(filepath.Join(a, "x.txt"), a) || underRoot(a+"2", a) {
		t.Error("underRoot")
	}
}

// dirOutsideTheNoiseFilter is a directory the collectors will actually
// report. On Windows, t.TempDir sits under AppData\Local\Temp, and isNoise
// drops that tree on purpose.
func dirOutsideTheNoiseFilter(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if !isNoise(filepath.Join(dir, "x")) {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err = os.MkdirTemp(home, "dssone-sync-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// A file written into a sync folder is reported once, as cloud_sync with
// the provider's host and the account kind -- and not again by the file
// collector watching the same folder.
func TestAWriteIntoASyncFolderIsCloudSyncNotAFileWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("polls the file system")
	}
	root := dirOutsideTheNoiseFilter(t)
	c := &CloudSyncCollector{
		actor: func() collector.Actor { return collector.Actor{User: "asha"} },
		discover: func() []SyncRoot {
			return []SyncRoot{{Provider: ProviderOneDrive, Path: root, Host: "bankltd-my.sharepoint.com",
				Account: policy.AccountCorporate, AccountDomain: "bank.example"}}
		},
		every: time.Hour,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	syncOut := make(chan collector.Observation, 8)
	go func() { _ = c.Run(ctx, syncOut) }()

	files := NewFileCollector([]string{root}, nil)
	fileOut := make(chan collector.Observation, 8)
	go func() { _ = files.Run(ctx, fileOut) }()

	// Let both watchers prime before the write.
	deadline := time.Now().Add(5 * time.Second)
	for !InSyncRoot(filepath.Join(root, "x")) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(2500 * time.Millisecond)
	path := filepath.Join(root, "customers.csv")
	if err := os.WriteFile(path, []byte("name,pan\nA,ABCPE1234F\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	select {
	case obs := <-syncOut:
		if obs.Channel != collector.ChannelCloudSync || obs.Object.Path != path {
			t.Fatalf("observation = %+v", obs)
		}
		d := obs.Destination
		if d.Kind != "external" || d.Domain != "bankltd-my.sharepoint.com" ||
			d.Account != policy.AccountCorporate || d.AccountDomain != "bank.example" {
			t.Errorf("destination = %+v", d)
		}
	case <-ctx.Done():
		t.Fatal("no cloud_sync observation")
	}
	select {
	case obs := <-fileOut:
		t.Errorf("the file collector reported it too: %+v", obs)
	case <-time.After(3 * time.Second):
	}
}
