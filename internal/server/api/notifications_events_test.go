package api

import "testing"

func TestCleanRouteEventsKeepsKnownKindsOnce(t *testing.T) {
	got, err := cleanRouteEvents([]string{"incident.high", "incident.high"})
	if err != nil || len(got) != 1 || got[0] != "incident.high" {
		t.Fatalf("events = %v err %v", got, err)
	}
	if _, err := cleanRouteEvents(nil); err == nil {
		t.Fatal("an empty list was accepted")
	}
	if _, err := cleanRouteEvents([]string{"not.an.event"}); err == nil {
		t.Fatal("an unknown event was accepted")
	}
}
