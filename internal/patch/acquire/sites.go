package acquire

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acqstatus"
)

// maxSitePause is how long one run will leave a host alone after it asks
// us to come back later. A longer Retry-After is recorded at this cap.
var maxSitePause = 15 * time.Minute

type siteState struct {
	ok      bool
	limited time.Time
	detail  string
}

var (
	siteMu sync.Mutex
	sites  = map[string]*siteState{}
)

// resetSites clears the per-host record. Tests use it.
func resetSites() {
	siteMu.Lock()
	sites = map[string]*siteState{}
	siteMu.Unlock()
}

func siteOf(host string) *siteState {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return nil
	}
	s := sites[host]
	if s == nil {
		s = &siteState{}
		sites[host] = s
	}
	return s
}

func sitePaused(host string) error {
	siteMu.Lock()
	defer siteMu.Unlock()
	s := sites[strings.TrimSuffix(strings.ToLower(host), ".")]
	if s == nil || s.limited.IsZero() || !time.Now().Before(s.limited) {
		return nil
	}
	return fmt.Errorf("%s is rate-limited until %s; this run will not call it again", host, s.limited.UTC().Format(time.RFC3339))
}

func noteSiteOK(host string) {
	siteMu.Lock()
	defer siteMu.Unlock()
	s := siteOf(host)
	if s == nil {
		return
	}
	s.ok = true
	s.detail = ""
}

func noteSiteResult(host string, err error) {
	if err == nil {
		noteSiteOK(host)
		return
	}
	var he *HTTPStatusError
	if errorsAs(err, &he) && he.Code == http.StatusTooManyRequests {
		pause := he.RetryAfter
		if pause <= 0 {
			pause = time.Minute
		}
		if pause > maxSitePause {
			pause = maxSitePause
		}
		until := time.Now().Add(pause)
		siteMu.Lock()
		defer siteMu.Unlock()
		s := siteOf(host)
		if s == nil {
			return
		}
		if until.After(s.limited) {
			s.limited = until
		}
		s.detail = fmt.Sprintf("HTTP 429, retry after %s", pause.Round(time.Second))
		return
	}
	siteMu.Lock()
	defer siteMu.Unlock()
	s := siteOf(host)
	if s == nil {
		return
	}
	s.detail = err.Error()
}

func errorsAs(err error, target **HTTPStatusError) bool {
	return asHTTP(err, target)
}

// siteReports is the per-host table for the status report.
func siteReports(now time.Time) []acqstatus.Site {
	siteMu.Lock()
	defer siteMu.Unlock()
	var out []acqstatus.Site
	for host, s := range sites {
		item := acqstatus.Site{Host: host, Detail: s.detail, Status: "failed"}
		switch {
		case !s.limited.IsZero() && now.Before(s.limited):
			item.Status = "rate_limited"
			item.Until = s.limited.UTC().Format(time.RFC3339)
		case s.ok && s.detail == "":
			item.Status = "ok"
		}
		out = append(out, item)
	}
	return out
}

func retryAfterHeader(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n <= 0 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func retryAfterOf(err error) time.Duration {
	var he *HTTPStatusError
	if asHTTP(err, &he) {
		return he.RetryAfter
	}
	return 0
}
