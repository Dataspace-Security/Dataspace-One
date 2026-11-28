package agent

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/client"
	agentexc "github.com/dataspace-security/dssone/internal/agent/exceptions"
	"github.com/dataspace-security/dssone/internal/agent/policycache"
	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Approved exceptions on this device.
//
// The control plane signs a per-device document listing the exceptions
// approved for this device (protocol.ExceptionGrants). This loop fetches it
// -- every DefaultExceptionInterval, every exceptionFastInterval for an hour
// after a person files an exception request, and at once when the approval
// poll sees one decided -- and the store (internal/agent/exceptions) lays the
// grants over the verified bundle on every decision. Expiry is checked
// against this device's clock on every decision, so an exception lapses on
// time with the network gone.
//
// Why a poll of its own rather than riding the approval status poll alone:
// that poll stops asking about a request after browser.ApprovalCacheTTL,
// and an approver may decide an hour later; and a revocation has no request
// to poll for at all. The poll is cheap -- the server answers 204 while
// nothing has changed -- which is the price of not re-signing every scope's
// bundle on every approval (see internal/protocol/exceptions.go).

// DefaultExceptionInterval is how often the device asks whether its
// exceptions changed: what bounds how long a revocation takes to land on an
// online device.
const DefaultExceptionInterval = 2 * time.Minute

// exceptionFastInterval is the interval while a request is outstanding.
const exceptionFastInterval = 15 * time.Second

// exceptionFastWindow is how long after filing a request the fast interval
// applies.
const exceptionFastWindow = time.Hour

// grantedBundles lays the device's approved exceptions over the verified
// bundle. The cached bundle itself is never changed: each read is a shallow
// copy carrying the grants in force now.
type grantedBundles struct {
	*policycache.Cache
	grants *agentexc.Store
}

func (g grantedBundles) Bundle() *policy.Bundle {
	b := g.Cache.Bundle()
	if b == nil || g.grants == nil {
		return b
	}
	return b.WithGrants(g.grants.Grants(time.Now()))
}

// kickExceptions asks the exceptions loop to fetch now.
func (a *Agent) kickExceptions() {
	select {
	case a.exceptionKick <- struct{}{}:
	default:
	}
}

// exceptionLoop keeps the device's exceptions document current until ctx ends.
func (a *Agent) exceptionLoop(ctx context.Context) {
	interval := a.exceptionInterval
	if interval <= 0 {
		interval = DefaultExceptionInterval
	}
	for {
		err := a.refreshExceptions(ctx)
		if errors.Is(err, client.ErrUnauthorized) {
			if !a.waitAfterRejection(ctx) {
				return
			}
			continue
		}
		wait := interval
		if time.Now().UnixNano() < a.exceptionFastUntil.Load() && exceptionFastInterval < wait {
			wait = exceptionFastInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-a.exceptionKick:
		case <-time.After(wait):
		}
	}
}

// refreshExceptions fetches and adopts the document if it changed.
func (a *Agent) refreshExceptions(ctx context.Context) error {
	signed, err := a.api().Exceptions(ctx, a.exceptions.Seq())
	switch {
	case errors.Is(err, client.ErrUnauthorized):
		return err
	case errors.Is(err, client.ErrExceptionsUnavailable):
		return nil
	case err != nil:
		a.log.Debug("exceptions fetch failed", "err", err)
		return nil
	case signed == nil:
		return nil
	}
	if err := a.exceptions.Apply(*signed); err != nil {
		a.log.Warn("refused an exceptions document", "err", err)
	}
	return nil
}

// isExceptionKey reports whether an approval dedupe key is an exception
// request's (browser.exceptionDedupeKey).
func isExceptionKey(key string) bool { return strings.HasPrefix(key, "exception:") }

// exceptionDesk is the browser channel's view of the exceptions store.
type exceptionDesk struct{ a *Agent }

func (d exceptionDesk) RedeemCode(code string) (string, bool) {
	// While the device is isolated the code box takes the helpdesk's release
	// code too (ops.go). A code that is not this isolation's goes on to be
	// tried as an exception code.
	if msg, ok, handled := d.a.releaseIsolationCode(code); handled {
		return msg, ok
	}
	b := d.a.cache.Bundle()
	if b == nil {
		return "This device has no policy yet, so there is nothing to make an exception to.", false
	}
	policies := make([]agentexc.Policy, 0, len(b.Policies))
	for _, p := range b.Policies {
		policies = append(policies, agentexc.Policy{ID: p.ID, Name: p.Name})
	}
	got, err := d.a.exceptions.Redeem(code, policies)
	switch {
	case err == nil:
		d.a.log.Info("offline exception code accepted", "policy_id", got.PolicyID, "expires", got.Expires)
		return "Your exception for “" + nameOr(got.PolicyName) + "” is approved until " + untilWords(got.Expires) + ".", true
	case errors.Is(err, exceptioncode.ErrMalformed):
		return "That does not look like an exception code. It is twelve letters and numbers, like ABCD-EFGH-JKMN.", false
	case errors.Is(err, exceptioncode.ErrExpired):
		return "That code has expired. Ask your administrator for a new one.", false
	case errors.Is(err, exceptioncode.ErrTooLong):
		return "That code cannot be checked: this computer's clock may be wrong.", false
	case errors.Is(err, agentexc.ErrUsed):
		return "That code has already been used on this computer.", false
	case errors.Is(err, agentexc.ErrRevoked):
		return "That code has been withdrawn by your administrator.", false
	case errors.Is(err, agentexc.ErrTooManyTries):
		return "Too many codes that did not work. Wait a few minutes and try again.", false
	case errors.Is(err, agentexc.ErrNoKey):
		return "This computer cannot check exception codes until it has connected to your organisation once.", false
	default:
		d.a.log.Info("offline exception code refused", "err", err)
		return "That code is not valid on this computer. Check it with your administrator.", false
	}
}

func (d exceptionDesk) TakeNotices() []browser.ExceptionNotice {
	var out []browser.ExceptionNotice
	for _, n := range d.a.exceptions.TakeNotices() {
		msg := ""
		if n.Status == protocol.ApprovalStatusApproved && n.Until != nil && n.Once {
			msg = "Your exception for “" + nameOr(n.PolicyName) + "” is approved for one use, until " + untilWords(*n.Until) + ". Try again now."
		} else if n.Status == protocol.ApprovalStatusApproved && n.Until != nil {
			msg = "Your exception for “" + nameOr(n.PolicyName) + "” is approved until " + untilWords(*n.Until) + "."
		} else {
			msg = "Your exception request for “" + nameOr(n.PolicyName) + "” was declined"
			if note := strings.TrimSpace(n.Note); note != "" {
				msg += ": " + note
			}
			msg += "."
		}
		out = append(out, browser.ExceptionNotice{Status: n.Status, Message: msg})
	}
	return out
}

func nameOr(name string) string {
	if strings.TrimSpace(name) == "" {
		return "a data-protection policy"
	}
	return name
}

// untilWords is an expiry in this device's local time, the way a person
// reads it: "17:45 on Tue 24 Nov".
func untilWords(t time.Time) string {
	return t.Local().Format("15:04 on Mon 2 Jan")
}
