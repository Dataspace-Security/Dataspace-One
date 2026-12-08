//go:build !windows

package collectors

import "testing"

func TestMachineIDTellsSameNamedMachinesAndClonesApart(t *testing.T) {
	a, _ := machineIDFrom("aaaa", "4C4C4544-0000-1000-8000-B1C04F000001", "ubuntu")
	b, _ := machineIDFrom("bbbb", "4C4C4544-0000-1000-8000-B1C04F000002", "ubuntu")
	if a == b {
		t.Fatal("two machines named ubuntu share an id")
	}
	clone, _ := machineIDFrom("aaaa", "4C4C4544-0000-1000-8000-B1C04F000009", "ubuntu")
	if clone == a {
		t.Fatal("a clone that kept machine-id shares the template's id")
	}
	again, _ := machineIDFrom("AAAA\n", "4c4c4544-0000-1000-8000-b1c04f000001", "renamed")
	if again != a {
		t.Fatal("a rename changed the id")
	}
	placeholder1, _ := machineIDFrom("", "00000000-0000-0000-0000-000000000000", "h1")
	placeholder2, _ := machineIDFrom("", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "h2")
	if placeholder1 == placeholder2 {
		t.Fatal("placeholder hardware UUIDs made two machines one")
	}
	if _, err := machineIDFrom("", "", ""); err == nil {
		t.Fatal("no id at all must be an error")
	}
	if got, err := MachineID(); err != nil || len(got) != 64 {
		t.Fatalf("MachineID on this machine: %q %v", got, err)
	}
}
