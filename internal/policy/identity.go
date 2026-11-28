package policy

import "strings"

// Who a subject names, against who an endpoint reports.
//
// A subject's users -- typed by an administrator, or the members a directory
// group expands to (subjectgroups.go), which are email addresses (the SCIM
// userName, which this product requires to be the address, so also the UPN
// where the directory uses one) -- are compared with the user the endpoint
// reports, and endpoints do not report email: Windows reports DOMAIN\name,
// a profile folder or macOS/Linux a bare login, a directory-joined Linux
// machine name@domain.
//
// The comparison fails closed. It decides policy scopes, but also exception
// carve-outs and "not" exclusions (suppressedBy, Condition.Not), where a
// match that is too loose waives a block for someone it was never meant
// for: a local account "cfo" (LAPTOP-7\cfo, or a bare "cfo" on a Mac) is not
// cfo@corp.example, and SUBSID\j.smith in another directory is not
// j.smith@corp.example. So IdentityMatches, case-insensitively:
//
//   - equal as written: always the same account;
//   - an address name@domain and a DOMAIN\login: the same account only when
//     the workspace has mapped that NetBIOS domain to that verified email
//     domain (IdentityDomains, a per-domain admin setting carried in the
//     bundle) and login equals name -- the convention a directory follows
//     when the account name is the UPN prefix (jdoe@corp.example signs in
//     to Windows as CORP\jdoe, CORP mapped to corp.example);
//   - anything else is a different account: two different addresses, two
//     different DOMAIN\login, and a bare login against anything but the
//     same bare login -- a bare login says nothing about which directory,
//     if any, issued it.
//
// Someone whose endpoint form is not covered (a Mac's bare login, an
// Entra-joined "AzureAD\JaneDoe", a domain nobody mapped) is not matched;
// the policy editor counts them (store.DirectoryGroup.Unmatched, whose SQL
// is this same rule) so a rule scoped to them is not believed enforced.
func IdentityMatches(entry, reported string, domains IdentityDomains) bool {
	entry, reported = strings.TrimSpace(entry), strings.TrimSpace(reported)
	if entry == "" || reported == "" {
		return false
	}
	if strings.EqualFold(entry, reported) {
		return true
	}
	eKind, eQual, eLogin := identityParts(entry)
	rKind, rQual, rLogin := identityParts(reported)
	switch {
	case eKind == identityEmail && rKind == identityDomain:
		return domains.maps(rQual, eQual) && strings.EqualFold(eLogin, rLogin)
	case eKind == identityDomain && rKind == identityEmail:
		return domains.maps(eQual, rQual) && strings.EqualFold(eLogin, rLogin)
	}
	return false
}

// IdentityDomains maps a Windows NetBIOS domain to the verified email domain
// whose people sign in under it (CORP -> corp.example), both lower-cased.
// The server fills it only from domains the workspace has verified and an
// administrator has mapped (store.IdentityDomains); nil maps nothing, so
// only exact forms match.
type IdentityDomains map[string]string

func (d IdentityDomains) maps(netbios, emailDomain string) bool {
	if len(d) == 0 || netbios == "" || emailDomain == "" {
		return false
	}
	got, ok := d[strings.ToLower(netbios)]
	return ok && got == strings.ToLower(emailDomain)
}

// IdentityForms lists the forms the mapping ties to id, id itself first,
// lower-cased: an address's mapped DOMAIN\name forms, a DOMAIN\name's
// address. Exactly the forms IdentityMatches would match id with, so a
// caller that can only compare strings (a legal hold's SQL) compares the
// same way.
func IdentityForms(id string, domains IdentityDomains) []string {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return nil
	}
	out := []string{id}
	kind, qual, login := identityParts(id)
	switch kind {
	case identityEmail:
		for nb, dom := range domains {
			if dom == qual && login != "" {
				out = append(out, nb+`\`+login)
			}
		}
	case identityDomain:
		if dom, ok := domains[qual]; ok && login != "" {
			out = append(out, login+"@"+dom)
		}
	}
	return out
}

// IdentityLogin is the sign-in name of a user reference: the part before
// "@" of an address, after "\" of DOMAIN\name, or a bare login.
func IdentityLogin(id string) string {
	_, _, login := identityParts(strings.TrimSpace(id))
	return login
}

type identityKind int

const (
	identityBare identityKind = iota
	identityEmail
	identityDomain
)

// identityParts splits a user reference into its form, its qualifier (the
// address's domain, or the NetBIOS domain) and its sign-in name. The last
// "\" or "@" splits, as store's identity SQL does.
func identityParts(s string) (identityKind, string, string) {
	if i := strings.LastIndex(s, `\`); i >= 0 {
		return identityDomain, s[:i], s[i+1:]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		return identityEmail, s[i+1:], s[:i]
	}
	return identityBare, "", s
}

// usersMatch reports whether any of a subject's users is the reported user.
func usersMatch(users []string, reported string, domains IdentityDomains) bool {
	for _, u := range users {
		if IdentityMatches(u, reported, domains) {
			return true
		}
	}
	return false
}
