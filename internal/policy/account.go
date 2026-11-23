package policy

import (
	"reflect"
	"sort"
	"strings"
)

// consumerMailDomains are address domains that only ever belong to personal
// accounts. An account in one of these is personal whatever the tenant has
// configured, which is what lets destination.account say something useful
// before an administrator has listed the corporate domains at all.
var consumerMailDomains = map[string]bool{
	"gmail.com": true, "googlemail.com": true,
	"outlook.com": true, "hotmail.com": true, "live.com": true, "msn.com": true,
	"yahoo.com": true, "yahoo.co.in": true, "rediffmail.com": true,
	"icloud.com": true, "me.com": true, "proton.me": true, "protonmail.com": true,
}

// IsConsumerMailDomain reports whether d is a domain only personal accounts
// live in. The API refuses one as a corporate domain: listing gmail.com
// would make every Gmail account "corporate".
func IsConsumerMailDomain(d string) bool {
	return consumerMailDomains[strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*.")]
}

// NormaliseDomainPattern lower-cases and trims a domain or "*.domain"
// pattern and reports whether it is shaped like one -- the check every
// domain list a tenant types in (corporate domains, source domains) goes
// through before it is stored.
func NormaliseDomainPattern(raw string) (string, bool) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	host := strings.TrimPrefix(d, "*.")
	return d, plausibleDomain(host)
}

// ClassifyAccount turns what the browser could tell about the account signed
// in to a site into AccountPersonal, AccountCorporate, or "" for unknown.
//
// consumer is the site saying so itself: outlook.live.com and
// onedrive.live.com only ever host personal Microsoft accounts, whatever the
// address. domain is the account's own email domain (or, for a Microsoft 365
// tenant read from a SharePoint host, its tenant.onmicrosoft.com domain).
//
// "Personal" here means "not one of ours": an account in a domain the tenant
// has not listed as corporate, which includes another organisation's work
// account. That is the question an exfiltration rule is asking. With no
// corporate domains configured, only a consumer site or a consumer mail
// domain can be classified; everything else is unknown, because calling the
// tenant's own Google Workspace "personal" would block the people the rule
// is meant to leave alone.
func ClassifyAccount(domain string, consumer bool, corporate []string) string {
	if consumer {
		return AccountPersonal
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || !plausibleDomain(domain) {
		return ""
	}
	for _, c := range corporate {
		if accountDomainMatch(c, domain) {
			return AccountCorporate
		}
	}
	if consumerMailDomains[domain] {
		return AccountPersonal
	}
	if len(corporate) == 0 {
		return ""
	}
	return AccountPersonal
}

// accountDomainMatch is domainMatch, plus a bare corporate domain covering
// its own subdomains: an account at eu.company.com belongs to company.com.
func accountDomainMatch(pattern, domain string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if domainMatch(pattern, domain) {
		return true
	}
	return !strings.HasPrefix(pattern, "*.") && pattern != "" && strings.HasSuffix(domain, "."+pattern)
}

// plausibleDomain refuses anything that is not shaped like a hostname, so a
// value the extension made up cannot reach a comparison as something else.
func plausibleDomain(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, r := range d {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
		default:
			return false
		}
	}
	return !strings.HasPrefix(d, ".") && !strings.Contains(d, "..")
}

// matchesAccount applies destination.account as a qualifier on top of the
// other destination selectors, which stay an any-of among themselves.
//
// Alone, account matches on the account kind. Beside domains (or kinds, or
// anything else the selector carries) it narrows them: "drive.google.com and
// a personal account", not "drive.google.com or any personal account" --
// the second is never what an author writing both meant.
func (d DestinationSel) matchesAccount(in Input) bool {
	if d.Account == "" {
		return d.matches(in)
	}
	if in.Destination.Account == "" || !strings.EqualFold(d.Account, in.Destination.Account) {
		return false
	}
	rest := d
	rest.Account = ""
	if rest.matches(in) {
		return true
	}
	return !destinationHasTarget(rest)
}

// destinationHasTarget reports whether a selector names anything besides the
// account. Reflective so that a selector field added later (by anyone) is
// counted without this function having to be told about it -- if it were not,
// account beside the new field would widen to "any site with that account".
func destinationHasTarget(d DestinationSel) bool {
	v := reflect.ValueOf(d)
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		switch f.Kind() {
		case reflect.Slice, reflect.Map, reflect.String:
			if f.Len() > 0 {
				return true
			}
		default:
			if !f.IsZero() {
				return true
			}
		}
	}
	return false
}

// anyDomainMatch reports whether any host matches any pattern.
func anyDomainMatch(patterns, hosts []string) bool {
	for _, h := range hosts {
		for _, p := range patterns {
			if domainMatch(p, h) {
				return true
			}
		}
	}
	return false
}

// Detectors returns every detector id the condition names, sorted and
// without duplicates -- what a block prompt uses to say which kind of data
// it was about.
func (c Condition) Detectors() []string {
	seen := map[string]bool{}
	var walk func(Condition)
	walk = func(c Condition) {
		for _, sub := range c.All {
			walk(sub)
		}
		for _, sub := range c.Any {
			walk(sub)
		}
		// A detector under a not is what the rule is *not* about.
		if c.Data != nil && c.Data.Detector != "" {
			seen[c.Data.Detector] = true
		}
	}
	walk(c)
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}
