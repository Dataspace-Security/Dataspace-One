// Package aitier checks an operator's enterprise or consumer label for an
// AI host. It does not call a vendor, and it does not decide the tier itself.
package aitier

import (
	"errors"
	"strings"
)

// Host returns a lowercase hostname. A URL, a path, a port and a wildcard
// are refused.
func Host(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" || len(h) > 200 || strings.ContainsAny(h, " \t\r\n\x00/@:*?\\") {
		return "", errors.New("aitier: host must be a hostname, with no scheme or path")
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || !strings.Contains(h, ".") {
		return "", errors.New("aitier: host must be a hostname, with no scheme or path")
	}
	return h, nil
}

// Tier returns enterprise or consumer.
func Tier(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "enterprise":
		return "enterprise", nil
	case "consumer":
		return "consumer", nil
	default:
		return "", errors.New("aitier: tier must be enterprise or consumer")
	}
}
