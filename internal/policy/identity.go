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
// machine name@domain. A plain comparison therefore never matched a group
// member on an endpoint, and a "not group X" exclusion excluded nobody.
//
// IdentityMatches compares the forms case-insensitively:
//
//   - equal as written: always the same account;
//   - both qualified the same way (two addresses, or two DOMAIN\name) and
//     different: different accounts, whatever the names;
//   - otherwise the sign-in names must be equal: the part before "@" of an
//     address, the part after "\" of DOMAIN\name, or a bare login. That is
//     the convention a directory follows when the account name is the UPN
//     prefix (jdoe@corp.example signs in to Windows as CORP\jdoe). The
//     NetBIOS domain cannot be checked against the address's domain -- the
//     endpoint does not know their correspondence -- so it is not.
//
// Someone whose computer sign-in name is not their address's prefix (an
// Entra-joined "AzureAD\JaneDoe" for jane.doe@corp.example) is not matched;
// the policy editor says so (store.DirectoryGroup.Unmatched).
func IdentityMatches(entry, reported string) bool {
	entry, reported = strings.TrimSpace(entry), strings.TrimSpace(reported)
	if entry == "" || reported == "" {
		return false
	}
	if strings.EqualFold(entry, reported) {
		return true
	}
	eKind, eLogin := identityParts(entry)
	rKind, rLogin := identityParts(reported)
	if eKind != identityBare && eKind == rKind {
		return false
	}
	return eLogin != "" && strings.EqualFold(eLogin, rLogin)
}

type identityKind int

const (
	identityBare identityKind = iota
	identityEmail
	identityDomain
)

// identityParts splits a user reference into its form and its sign-in name.
func identityParts(s string) (identityKind, string) {
	if i := strings.LastIndex(s, `\`); i >= 0 {
		return identityDomain, s[i+1:]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		return identityEmail, s[:i]
	}
	return identityBare, s
}

// usersMatch reports whether any of a subject's users is the reported user.
func usersMatch(users []string, reported string) bool {
	for _, u := range users {
		if IdentityMatches(u, reported) {
			return true
		}
	}
	return false
}
