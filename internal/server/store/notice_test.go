package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The public notice is read without a principal, by slug. These pin the one
// rule that makes that safe: unknown, unpublished and deleted workspaces are
// indistinguishable.
func TestPublicNoticeBySlugAnswersOnlyForAPublishedLiveWorkspace(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "notice")

	if _, err := testDB.PublicNoticeBySlug(ctx, tenant.Slug); !errors.Is(err, store.ErrNoPublicNotice) {
		t.Fatalf("never-configured workspace: err = %v, want ErrNoPublicNotice", err)
	}
	if _, err := testDB.PublicNoticeBySlug(ctx, "no-such-workspace-"+tenant.Slug); !errors.Is(err, store.ErrNoPublicNotice) {
		t.Fatalf("unknown slug: err = %v, want ErrNoPublicNotice", err)
	}

	if err := testDB.SetNoticeSettings(ctx, tenant.ID, store.NoticeSettings{
		Published: false, ContactEmail: "privacy@notice.example", ExtraText: "Ask us anything.",
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.PublicNoticeBySlug(ctx, tenant.Slug); !errors.Is(err, store.ErrNoPublicNotice) {
		t.Fatalf("unpublished workspace: err = %v, want ErrNoPublicNotice", err)
	}

	if err := testDB.SetNoticeSettings(ctx, tenant.ID, store.NoticeSettings{
		Published: true, ContactEmail: "privacy@notice.example", ExtraText: "Ask us anything.",
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := testDB.PublicNoticeBySlug(ctx, tenant.Slug)
	if err != nil {
		t.Fatalf("published workspace: %v", err)
	}
	if got.TenantID != tenant.ID || got.TenantName != tenant.Name || got.Notice.ContactEmail != "privacy@notice.example" ||
		got.Notice.ExtraText != "Ask us anything." || got.Retention != nil {
		t.Errorf("public notice = %+v", got)
	}

	if _, err := testDB.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: tenant.ID, EventDays: 180, EvidenceDays: 30, IncidentDays: 730,
	}); err != nil {
		t.Fatal(err)
	}
	got, err = testDB.PublicNoticeBySlug(ctx, tenant.Slug)
	if err != nil || got.Retention == nil || got.Retention.EventDays != 180 {
		t.Errorf("retention on the notice = %+v (%v)", got.Retention, err)
	}

	settings, err := testDB.NoticeSettingsFor(ctx, tenant.ID)
	if err != nil || !settings.Published || settings.UpdatedAt == nil {
		t.Errorf("settings = %+v (%v)", settings, err)
	}

	admin := env.AdminConn(t)
	if _, err := admin.Exec(ctx, `update tenants set deleted_at = now() where id = $1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.PublicNoticeBySlug(ctx, tenant.Slug); !errors.Is(err, store.ErrNoPublicNotice) {
		t.Fatalf("deleted workspace: err = %v, want ErrNoPublicNotice", err)
	}
}
