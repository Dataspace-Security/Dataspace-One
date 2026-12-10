package agent

import "testing"

// One reader answers both consumers: the role item infrastructure patching
// reads, then the guests the connected-tools VM list reads. A host whose
// Get-VM failed still reports the role, and no guest twice.
func TestHyperVHostItemsIsTheOneSource(t *testing.T) {
	items := hyperVHostItems([]byte(`[{"id":"a1","name":"web01","state":"Running"}]`))
	if len(items) != 2 || items[0].Kind != kindHypervisor || items[0].ID != "hyper-v" ||
		items[1].Kind != kindHyperVVM || items[1].ID != "a1" {
		t.Fatalf("items = %+v", items)
	}
	if got := hyperVHostItems(nil); len(got) != 1 || got[0].ID != "hyper-v" {
		t.Fatalf("role without guests = %+v", got)
	}
}

func TestParseHyperV(t *testing.T) {
	out := []byte(`[{"id":"6A0C2E9B-1F2D-4C3B-9A8E-0123456789AB","name":"web01","state":"Running","mac":"00155D0A0B0C","serial":"1234-5678-9012"},` +
		`{"id":"","name":"broken"},{"id":"b1","name":"off","state":"Off","mac":"000000000000"}]`)
	items := parseHyperV(out)
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d: %+v", len(items), items)
	}
	a := items[0]
	if a.Kind != "hyperv_vm" || a.ID != "6a0c2e9b-1f2d-4c3b-9a8e-0123456789ab" || a.Name != "web01" ||
		a.Version != "Running" || a.MAC != "00:15:5d:0a:0b:0c" || a.Serial != "1234-5678-9012" {
		t.Errorf("item = %+v", a)
	}
	if items[1].MAC != "" {
		t.Errorf("an all-zero MAC was kept: %q", items[1].MAC)
	}
}

func TestParseHyperVSingleObjectAndGarbage(t *testing.T) {
	if got := parseHyperV([]byte(`{"ID":"x1","Name":"only","State":"Running"}`)); len(got) != 1 || got[0].ID != "x1" {
		t.Errorf("single object: %+v", got)
	}
	if got := parseHyperV([]byte(`not json`)); got != nil {
		t.Errorf("garbage: %+v", got)
	}
	if got := parseHyperV([]byte(`[]`)); len(got) != 0 {
		t.Errorf("no VMs: %+v", got)
	}
}
