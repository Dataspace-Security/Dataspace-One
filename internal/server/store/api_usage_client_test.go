package store_test

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// L-7 (final review 2): the API-usage meter cut the User-Agent at byte 120
// with no repair, so a key holder sending "\xff", or any non-ASCII agent
// whose 120th byte fell inside a character, made the insert fail and the
// call go uncounted -- metering evasion. It now uses the audit sanitiser.
func TestAnyUserAgentIsCountedAndStoredAsText(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	token := uuid.New()
	now := time.Now()
	for _, ua := range []string{
		"\xff\xfe not utf-8",
		strings.Repeat("a", 119) + "é and more",
		"nul\x00inside",
		"curl/8.5",
	} {
		if err := testDB.RecordAPIKeyCall(ctx, tenant.ID, token, now, store.APIUsageOK, ua); err != nil {
			t.Fatalf("user agent %q was not counted: %v", ua, err)
		}
		now = now.Add(time.Second)
	}
	usage, err := testDB.APIKeyUsageSince(ctx, tenant.ID, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(usage.Keys) != 1 || usage.Keys[0].Calls != 4 {
		t.Fatalf("usage = %+v, want 4 calls on one key", usage.Keys)
	}
	if last := usage.Keys[0].LastClient; last != "curl/8.5" {
		t.Errorf("last client = %q", last)
	}
	if err := testDB.RecordAPIKeyCall(ctx, tenant.ID, token, now.Add(time.Second), store.APIUsageOK, strings.Repeat("a", 119)+"é"); err != nil {
		t.Fatal(err)
	}
	usage, _ = testDB.APIKeyUsageSince(ctx, tenant.ID, now.Add(-time.Hour))
	if last := usage.Keys[0].LastClient; !utf8.ValidString(last) || len(last) > 120 || last != strings.Repeat("a", 119) {
		t.Errorf("a cut through a character stored %q (%d bytes)", last, len(last))
	}
}
