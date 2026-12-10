package agent

import (
	"errors"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

type fakeInventory struct {
	items []patchtypes.InventoryItem
	err   error
}

func (f fakeInventory) Inventory() ([]patchtypes.InventoryItem, bool, error) {
	return f.items, false, f.err
}

func TestPlatformListerReportsPackages(t *testing.T) {
	l := softwareLister("linux", fakeInventory{items: []patchtypes.InventoryItem{
		{Kind: "pkg", ID: "curl", Name: "curl", Version: "8.5.0"},
		{Kind: "pkg", ID: "only-id", Version: "1"},
		{Kind: "pkg"},
	}})
	got, err := l.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "curl" || got[0].Version != "8.5.0" || got[1].Name != "only-id" {
		t.Fatalf("got %+v", got)
	}
}

func TestPlatformListerPassesErrors(t *testing.T) {
	if _, err := softwareLister("linux", fakeInventory{err: errors.New("no dpkg")}).List(); err == nil {
		t.Fatal("want error")
	}
}

func TestSoftwareListerFallsBack(t *testing.T) {
	if _, ok := softwareLister("windows", fakeInventory{}).(platformLister); ok {
		t.Fatal("windows must keep its native lister")
	}
	if _, ok := softwareLister("linux", nil).(platformLister); ok {
		t.Fatal("no platform must fall back")
	}
}
