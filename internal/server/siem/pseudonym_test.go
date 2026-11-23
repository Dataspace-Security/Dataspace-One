package siem

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// TestTheSIEMFollowsThePseudonymSetting: with "Show pseudonyms until a case
// is opened" on, the SOC receives the pseudonym and a home directory without
// its account name -- the same thing the tenant's own lists show.
func TestTheSIEMFollowsThePseudonymSetting(t *testing.T) {
	f := newFixture(t, 0)
	ctx := context.Background()

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	f.fwd.sealer, f.fwd.people = sealer, people.NewResolver(f.db, sealer)
	sealedKey, err := f.fwd.people.NewKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetPrivacySettings(ctx, f.tenant.ID,
		store.PrivacySettings{CoachingEnabled: true, PseudonymiseUsers: true}, sealedKey, nil, time.Now()); err != nil {
		t.Fatal(err)
	}

	res, err := f.db.IngestEvent(ctx, f.tenant.ID, store.IncomingEvent{
		EventID: "pseudonymous", DeviceID: f.device, OccurredAt: time.Now().Add(-time.Hour),
		Channel: "usb", Operation: "copy", ActorUser: `CORP\a.sharma`,
		ObjectPath: `C:\Users\a.sharma\Documents\customers.csv`,
		Verdict:    "block", Enforced: true, CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 80, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.AdminConn(t).Exec(ctx,
		`update events set received_at = now() - interval '1 hour' where id = $1`, res.EventUUID); err != nil {
		t.Fatal(err)
	}
	f.rewind()
	f.pass()

	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	if len(f.sink.sent) == 0 || len(f.sink.sent[0]) == 0 {
		t.Fatal("nothing was delivered")
	}
	e := f.sink.sent[0][0]
	if !regexp.MustCompile(`^User [0-9A-F]{6}$`).MatchString(e.ActorUser) {
		t.Errorf("the SIEM got user %q, want a pseudonym", e.ActorUser)
	}
	if e.ObjectPath != `C:\Users\~\Documents\customers.csv` {
		t.Errorf("the SIEM got path %q", e.ObjectPath)
	}
	if line := FormatCEF("dlp.example", e); strings.Contains(strings.ToLower(line), "sharma") {
		t.Errorf("the rendered line names the user: %s", line)
	}
}
