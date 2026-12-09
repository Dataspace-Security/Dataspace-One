package ingest

import (
	"context"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/google/uuid"
)

// repeatInfo is the repeat-offender input to one event's score (PRD 4/5):
// how many incidents the actor had over the tenant's window, and the
// threshold. A zero threshold means "not loaded" and scores nothing.
//
// Rule 23: this raises a score, which is an indicator. It reaches what the
// product does to a person only through a policy condition on risk that an
// administrator wrote.
type repeatInfo struct {
	incidents, threshold, windowDays int
}

// repeatCache answers repeatInfo for the actors of one batch, one lookup per
// actor.
type repeatCache struct {
	threshold, windowDays int
	since                 time.Time
	counts                map[string]int
}

func newRepeatCache(ctx context.Context, s *Service, tenantID uuid.UUID) *repeatCache {
	st, err := s.db.GetInsiderRiskSettings(ctx, tenantID)
	if err != nil {
		// Fail open, visibly, like the other lookups: the event is scored
		// without the factor.
		s.reg.Counter(metrics.RiskLookupFailures,
			"Risk-scoring lookups that failed and were scored as no history.",
			map[string]string{"lookup": "repeat_settings"}, 1)
		return &repeatCache{}
	}
	return &repeatCache{threshold: st.RepeatThreshold, windowDays: st.RepeatWindowDays,
		since: time.Now().AddDate(0, 0, -st.RepeatWindowDays), counts: map[string]int{}}
}

func (c *repeatCache) lookup(ctx context.Context, s *Service, tenantID uuid.UUID, actor string) repeatInfo {
	actor = strings.TrimSpace(actor)
	if c == nil || c.threshold == 0 || actor == "" {
		return repeatInfo{}
	}
	n, ok := c.counts[actor]
	if !ok {
		var err error
		if n, err = s.db.IncidentCountForUser(ctx, tenantID, actor, c.since); err != nil {
			s.reg.Counter(metrics.RiskLookupFailures,
				"Risk-scoring lookups that failed and were scored as no history.",
				map[string]string{"lookup": "repeat_count"}, 1)
			return repeatInfo{}
		}
		c.counts[actor] = n
	}
	return repeatInfo{incidents: n, threshold: c.threshold, windowDays: c.windowDays}
}
