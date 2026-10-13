package notify

import (
	"testing"

	"github.com/google/uuid"
)

// A notice about one incident opens that incident, not the list it is
// somewhere in: the console's Incidents page selects ?id= on arrival.
func TestIncidentLinkOpensTheIncident(t *testing.T) {
	id := uuid.MustParse("01a13584-48f8-7680-b9e6-10e35c6c56ed")
	if got := IncidentLink(id); got != "/incidents?id=01a13584-48f8-7680-b9e6-10e35c6c56ed" {
		t.Errorf("IncidentLink = %q", got)
	}
	if got := IncidentLink(uuid.Nil); got != "/incidents" {
		t.Errorf("IncidentLink(nil) = %q, want the list", got)
	}
}
