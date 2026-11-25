package policy

import (
	"sort"
	"strings"
)

// MaxRecipientDomains bounds how many recipient domains one email carries
// into evaluation. A message to a thousand addresses is a mailing list, and
// what a policy asks of it -- "is any of these outside the organisation" --
// is answered long before the thousandth.
//
// The cap is applied only in ClassifyRecipients, and a list it cuts is marked
// Truncated: the recipients past the cap were not classified, so the message
// is not called "internal" on the strength of the cap full of the tenant's
// own domains. Truncating at the boundary (a capping NormaliseRecipientDomains)
// would lose that mark -- which is the whole point.
const MaxRecipientDomains = 50

// Recipients is how an email's destination reads to policy: whether every
// recipient is inside the organisation, which account kind the furthest one
// is, and the domains themselves.
type Recipients struct {
	// Kind is "internal" when every recipient domain is one of the
	// organisation's own, "external" otherwise -- including when there are
	// no recipients yet (an attachment added before the To line), because a
	// message that is going somewhere unknown is not known to stay inside.
	Kind string
	// Account is AccountPersonal when any recipient is outside the
	// organisation (ClassifyAccount's "not one of ours"), AccountCorporate
	// when all of them are inside, and "" when that cannot be said.
	Account string
	// First is the first recipient domain outside the organisation, or the
	// first domain when all are inside: what an event names as its
	// destination host.
	First string
	// Domains are the normalised, de-duplicated recipient domains, sorted.
	Domains []string
	// Truncated is true when the message carried more recipient domains than
	// the cap keeps: some recipients were not classified, so their being
	// inside the organisation cannot be asserted.
	Truncated bool
}

// ClassifyRecipients decides an email's destination from its recipients'
// domains -- never their addresses, which nothing on the endpoint or the
// server keeps.
//
// sender is the domain of the mailbox the message is sent from, when it is
// known. It counts as the organisation's own when no corporate domains are
// configured and it is not a consumer mail domain: a tenant that has not
// listed its domains yet still gets "a colleague at the same company is
// internal" rather than every message reading as external.
func ClassifyRecipients(domains []string, sender string, corporate []string) Recipients {
	own := corporate
	if len(own) == 0 {
		if s := normaliseRecipient(sender); s != "" && !consumerMailDomains[s] {
			own = []string{s}
		}
	}

	seen := map[string]bool{}
	var out Recipients
	for _, raw := range domains {
		d := normaliseRecipient(raw)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		if len(out.Domains) == MaxRecipientDomains {
			// The cap keeps the first MaxRecipientDomains; whatever came after
			// was not classified, so the message must be treated as going
			// somewhere unknown -- not the organisation's own domain that
			// happened to fill the cap.
			out.Truncated = true
			break
		}
		out.Domains = append(out.Domains, d)
	}
	sort.Strings(out.Domains)

	out.Kind = "external"
	if len(out.Domains) == 0 && !out.Truncated {
		return out
	}
	// internal is true only when every kept recipient is one of the
	// organisation's own domains. A truncated list cannot be internal: the
	// recipients past the cap were not classified, so at least one may be
	// outside, and a rule that blocks an outside domain must not be fooled
	// by a cap full of the tenant's own subdomains.
	internal := !out.Truncated
	for _, d := range out.Domains {
		inside := false
		for _, c := range own {
			if accountDomainMatch(c, d) {
				inside = true
				break
			}
		}
		if !inside {
			internal = false
			if out.First == "" {
				out.First = d
			}
		}
	}
	if internal {
		out.Kind, out.Account, out.First = "internal", AccountCorporate, out.Domains[0]
		return out
	}
	// Outside the organisation is "personal" in ClassifyAccount's sense only
	// when the organisation's own domains are known, or the recipient is a
	// consumer mail domain; otherwise it is unknown, the same stance
	// ClassifyAccount takes.
	if len(own) > 0 || consumerMailDomains[out.First] {
		out.Account = AccountPersonal
	}
	return out
}

// normaliseRecipient keeps a recipient domain only if it is shaped like one.
// A whole address that arrives anyway is cut to its domain here, so the
// local part is never carried further.
func normaliseRecipient(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.LastIndexByte(d, '@'); i >= 0 {
		d = d[i+1:]
	}
	d = strings.TrimSuffix(d, ".")
	if !plausibleDomain(d) {
		return ""
	}
	return d
}

// NormaliseRecipientDomains is normaliseRecipient over a list, de-duplicated,
// for a boundary (the browser channel, the mail add-in endpoint) that must not
// carry anything that is not a domain. The cap is not applied here: it is a
// classification decision, and the classifier must see that the message was
// cut (ClassifyRecipients' Truncated) -- a boundary that truncates first would
// hand it a list that is indistinguishable from one that was small.
func NormaliseRecipientDomains(raw []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range raw {
		d := normaliseRecipient(r)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}
