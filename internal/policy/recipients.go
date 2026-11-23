package policy

import (
	"sort"
	"strings"
)

// MaxRecipientDomains bounds how many recipient domains one email carries
// into evaluation. A message to a thousand addresses is a mailing list, and
// what a policy asks of it -- "is any of these outside the organisation" --
// is answered long before the thousandth.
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
		out.Domains = append(out.Domains, d)
		if len(out.Domains) == MaxRecipientDomains {
			break
		}
	}
	sort.Strings(out.Domains)

	out.Kind = "external"
	if len(out.Domains) == 0 {
		return out
	}
	internal := true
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

// NormaliseRecipientDomains is normaliseRecipient over a list, de-duplicated
// and capped at MaxRecipientDomains, for a boundary (the browser channel, the
// mail add-in endpoint) that must not carry anything that is not a domain.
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
		if len(out) == MaxRecipientDomains {
			break
		}
	}
	return out
}
