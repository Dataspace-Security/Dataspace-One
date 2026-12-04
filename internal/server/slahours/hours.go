// Package slahours is how long an open incident has, by severity.
// A missing setting uses the defaults. This is not a support contract.
package slahours

import (
	"errors"
	"time"
)

// Hours is the response window for each severity, in whole hours.
type Hours struct {
	High   int `json:"high_hours"`
	Medium int `json:"medium_hours"`
	Low    int `json:"low_hours"`
}

// Default is the window an incident gets when the workspace has not set one.
// High is a same-shift response. Anything that is not high or low, including
// medium, uses Medium.
func Default() Hours {
	return Hours{High: 4, Medium: 24, Low: 5 * 24}
}

// Duration is the window for this severity.
func (h Hours) Duration(severity string) time.Duration {
	switch severity {
	case "critical":
		// N8: critical must not fall through to Medium (24h), which is longer
		// than High. Use half of High, at least 1 hour, until a dedicated
		// critical_hours setting exists.
		hrs := h.High / 2
		if hrs < 1 {
			hrs = 1
		}
		return time.Duration(hrs) * time.Hour
	case "high":
		return time.Duration(h.High) * time.Hour
	case "low":
		return time.Duration(h.Low) * time.Hour
	default:
		return time.Duration(h.Medium) * time.Hour
	}
}

// Clean refuses a window outside 1 to 720 hours. The three values do not
// have to be in order.
func Clean(h Hours) (Hours, error) {
	if !allowed(h.High) || !allowed(h.Medium) || !allowed(h.Low) {
		return Hours{}, errors.New("slahours: each window is between 1 and 720 hours")
	}
	return h, nil
}

func allowed(h int) bool { return h >= 1 && h <= 720 }
