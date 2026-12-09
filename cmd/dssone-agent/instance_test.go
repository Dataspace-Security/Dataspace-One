package main

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestInstanceFlags(t *testing.T) {
	if in, err := instanceFrom("", "Pool-A", true); err != nil || in.Kind != protocol.InstanceVDI || !in.NonPersistent {
		t.Fatalf("pool implies vdi: %+v %v", in, err)
	}
	for _, bad := range [][3]any{{"vdi", "", false}, {"cloud", "p", false}, {"", "", true}, {"desktop", "", false}} {
		if _, err := instanceFrom(bad[0].(string), bad[1].(string), bad[2].(bool)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if in, err := instanceFrom("cloud", "", false); err != nil || in.Kind != protocol.InstanceCloud {
		t.Fatalf("cloud: %+v %v", in, err)
	}
}

// Every session of a pool desktop is the same device: its id is its pool and
// slot, whatever the VM underneath.
func TestVDIMachineIDIsPoolAndSlot(t *testing.T) {
	a := collectors.VDIMachineID("Pool-A", "VDI-001")
	if a != collectors.VDIMachineID(" pool-a ", "vdi-001") {
		t.Fatal("case or spacing changed the id")
	}
	if a == collectors.VDIMachineID("Pool-A", "VDI-002") || a == collectors.VDIMachineID("Pool-B", "VDI-001") {
		t.Fatal("different slots or pools share an id")
	}
	id, err := machineIDFor(&protocol.Instance{Kind: protocol.InstanceVDI, Pool: "Pool-A"})
	plain, _ := collectors.MachineID()
	if err != nil || id == plain {
		t.Fatalf("a pool desktop used the machine's own id: %v", err)
	}
}
