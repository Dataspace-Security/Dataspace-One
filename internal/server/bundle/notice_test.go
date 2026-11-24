package bundle_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/store"
)

func (h *harness) latestBundle(t *testing.T) *policy.Bundle {
	t.Helper()
	signed, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	b, err := signed.Verify(h.publicKey(t), 0)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return b
}

// The block/warn panel links to the employee notice only once the tenant has
// published it, and only when the deployment knows its public origin.
func TestBundleCarriesTheNoticeLinkOnlyOncePublished(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)
	h.svc.SetNoticeBase(bundle.OriginOf("https://console.example/app/"))

	h.publish(t, nil)
	if got := h.latestBundle(t).NoticeURL; got != "" {
		t.Fatalf("unpublished notice, yet the bundle links %q", got)
	}

	if err := h.env.DB.SetNoticeSettings(context.Background(), h.tenant.ID,
		store.NoticeSettings{Published: true}, nil, time.Now()); err != nil {
		t.Fatalf("publish notice: %v", err)
	}
	h.publish(t, nil)
	want := "https://console.example/notice/" + h.tenant.Slug
	if got := h.latestBundle(t).NoticeURL; got != want {
		t.Fatalf("published notice: bundle links %q, want %q", got, want)
	}

	// Withdrawn, the next bundle drops the link again.
	if err := h.env.DB.SetNoticeSettings(context.Background(), h.tenant.ID,
		store.NoticeSettings{Published: false}, nil, time.Now()); err != nil {
		t.Fatalf("withdraw notice: %v", err)
	}
	h.publish(t, nil)
	if got := h.latestBundle(t).NoticeURL; got != "" {
		t.Fatalf("withdrawn notice, yet the bundle links %q", got)
	}
}

func TestNoNoticeLinkWithoutAPublicOrigin(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)
	if err := h.env.DB.SetNoticeSettings(context.Background(), h.tenant.ID,
		store.NoticeSettings{Published: true}, nil, time.Now()); err != nil {
		t.Fatalf("publish notice: %v", err)
	}
	h.publish(t, nil)
	if got := h.latestBundle(t).NoticeURL; got != "" {
		t.Fatalf("no -base-url, yet the bundle links %q", got)
	}
}

func TestOriginOf(t *testing.T) {
	for raw, want := range map[string]string{
		"https://console.example":          "https://console.example",
		"https://console.example/app/":     "https://console.example",
		"http://localhost:8080/app":        "http://localhost:8080",
		"":                                 "",
		"console.example":                  "",
		"ftp://console.example":            "",
		"https://console.example:8443/x/y": "https://console.example:8443",
	} {
		if got := bundle.OriginOf(raw); got != want {
			t.Errorf("OriginOf(%q) = %q, want %q", raw, got, want)
		}
	}
}
