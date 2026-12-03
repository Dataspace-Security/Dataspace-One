package patch

import "testing"

func TestPeerCacheStaysOffUntilASiteIsMeasured(t *testing.T) {
	measured, enabled, reason := PeerCache(0)
	if measured || enabled || reason == "" {
		t.Fatalf("unmeasured = %v %v %q", measured, enabled, reason)
	}
	measured, enabled, reason = PeerCache(3)
	if !measured || enabled {
		t.Fatalf("measured = %v enabled %v", measured, enabled)
	}
	if reason == "" {
		t.Fatal("a measured site did not say why peer cache is off")
	}
}
