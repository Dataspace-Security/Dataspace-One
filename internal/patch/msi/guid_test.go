package msi

import "testing"

func TestPackGUIDRoundTrip(t *testing.T) {
	guid := "{C1DFDF69-5945-32F2-A35E-EE94C99C7CF4}"
	packed := PackGUID(guid)
	if packed == "" || len(packed) != 32 {
		t.Fatalf("packed %q", packed)
	}
	if got := UnpackGUID(packed); got != guid {
		t.Fatalf("unpack %q, want %s", got, guid)
	}
	if UnpackGUID("not-a-guid") != "" || PackGUID("nope") != "" {
		t.Fatal("non-GUIDs must come back empty")
	}
}
