package agentversion

import (
	"errors"
	"strings"
	"sync/atomic"
)

// The minimum supported agent version (PRD Part I / Rule 21): below it, an
// agent is told to update on every heartbeat and the console shows it as
// unsupported. Two settings, and the newer one wins:
//
//   - platform-wide, set by whoever runs the control plane (the server's
//     -min-agent-version flag, DLP_MIN_AGENT_VERSION): the floor below which
//     the vendor no longer supports a build at all;
//   - per tenant, set by the tenant's administrators (coverage settings):
//     an organisation that wants its fleet on a newer build than that.
//
// A tenant can raise the floor, never lower it below the platform's.

var platformMinimum atomic.Value // string

// ErrBadMinimum is a minimum that is not a release version.
var ErrBadMinimum = errors.New("agentversion: a minimum version must be a release like 1.4.0")

// ValidMinimum checks a minimum version setting. Empty means none. A
// pre-release cannot be a minimum: two pre-releases of one core cannot be
// ordered (Compare), so "older than 1.4.0-rc1" has no answer for most builds.
func ValidMinimum(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	p, ok := parse(v)
	if !ok || p.pre != "" || len(v) > 64 {
		return ErrBadMinimum
	}
	return nil
}

// SetPlatformMinimum sets the platform-wide minimum, at server start.
func SetPlatformMinimum(v string) error {
	v = strings.TrimSpace(v)
	if err := ValidMinimum(v); err != nil {
		return err
	}
	platformMinimum.Store(v)
	return nil
}

// PlatformMinimum is the platform-wide minimum, "" when none is set.
func PlatformMinimum() string {
	v, _ := platformMinimum.Load().(string)
	return v
}

// EffectiveMinimum is the minimum that applies to a tenant: the newer of the
// platform's and the tenant's. Either may be empty.
func EffectiveMinimum(platform, tenant string) string {
	platform, tenant = strings.TrimSpace(platform), strings.TrimSpace(tenant)
	switch {
	case platform == "":
		return tenant
	case tenant == "":
		return platform
	case Older(platform, tenant):
		return tenant
	default:
		return platform
	}
}

// Unsupported reports whether an agent running version is below minimum. An
// agent whose version cannot be ordered against the minimum (a name that is
// not a version at all) is not called unsupported: the console says what it
// knows, and a development build is not a fleet problem. A version reported
// empty (an agent too old to report one) is unsupported whenever a minimum
// is set.
func Unsupported(running, minimum string) bool {
	if strings.TrimSpace(minimum) == "" {
		return false
	}
	if strings.TrimSpace(running) == "" {
		return true
	}
	return Older(running, minimum)
}
