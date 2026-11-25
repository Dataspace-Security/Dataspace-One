package notify_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

// One score, one band, everywhere: the console (risk.BandOf), the email and
// in-app notifications (notify.RiskBand) and the SIEM feed (siem.Severity)
// must agree for every score. They had three different sets of cut-offs, so
// a score of 80 read High on the console, Critical in email and CEF 8.
func TestEverySurfaceReadsTheSameBand(t *testing.T) {
	cef := map[risk.Band]int{risk.Low: 3, risk.Medium: 5, risk.High: 8, risk.Critical: 10}
	for score := 1; score <= 100; score++ {
		band := risk.BandOf(score)
		if got := notify.RiskBand(score); !strings.EqualFold(got, string(band)) {
			t.Errorf("score %d: console band %s, notification band %s", score, band, got)
		}
		if got := siem.Severity(score); got != cef[band] {
			t.Errorf("score %d: console band %s (CEF %d), SIEM severity %d", score, band, cef[band], got)
		}
	}
}
