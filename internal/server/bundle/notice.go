package bundle

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

// SetNoticeBase sets the public origin (scheme://host[:port]) the employee
// notice is served from, so a bundle can carry the link a block or warn
// message shows: <origin>/notice/<workspace slug>. Empty, the default,
// leaves every bundle without one. Set once at startup, before the service
// compiles anything.
func (s *Service) SetNoticeBase(origin string) {
	s.noticeBase = strings.TrimRight(origin, "/")
}

// OriginOf reduces the console's public address (-base-url) to its origin:
// the notice is served at the root of that origin whether or not the console
// itself is mounted under a prefix such as /app. Empty when raw is empty or
// not an absolute http(s) URL.
func OriginOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// noticeURLFor is the tenant's published notice link, or "" when no public
// origin is configured or the tenant has not published its notice.
//
// Read at signing, like the coaching settings: publishing or withdrawing the
// notice reaches devices with the next bundle. Empty for a tenant that never
// published, so its bundle is byte-identical to one signed before this
// existed.
func (s *Service) noticeURLFor(ctx context.Context, tenantID uuid.UUID) (string, error) {
	if s.noticeBase == "" {
		return "", nil
	}
	settings, err := s.db.NoticeSettingsFor(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("bundle: notice settings: %w", err)
	}
	if !settings.Published {
		return "", nil
	}
	tenant, err := s.db.GetTenant(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("bundle: tenant slug: %w", err)
	}
	return s.noticeBase + "/notice/" + url.PathEscape(tenant.Slug), nil
}
