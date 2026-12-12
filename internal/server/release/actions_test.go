package release

import "testing"

func TestPromoteAllAndHaltBelongToTheRingEngines(t *testing.T) {
	for _, a := range []Action{ActionPromoteAll, ActionHalt} {
		if !ValidAction(a) {
			t.Fatalf("%s is not a valid action", a)
		}
		for _, typ := range []Type{TypePolicy, TypeAgent} {
			if v, ok := EngineAction(typ, a); !ok || v != string(a) {
				t.Errorf("%s %s = %q, %v", typ, a, v, ok)
			}
		}
		if _, ok := EngineAction(TypePatch, a); ok {
			t.Errorf("a patch has no %s", a)
		}
	}
	// They are not in the per-row action list: the console offers them on
	// the release page.
	for _, a := range (Release{Type: TypePolicy, Status: StatusRolling, Ring: 1}).Allowed() {
		if a == ActionPromoteAll || a == ActionHalt {
			t.Errorf("%s leaked into Allowed()", a)
		}
	}
}
