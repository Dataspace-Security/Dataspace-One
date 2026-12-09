// Package ldapauth signs console members in with their LDAP / Active
// Directory password (PRD 16).
//
// The flow is the standard search-then-bind:
//
//  1. connect over LDAPS, or LDAP upgraded with StartTLS -- never in clear,
//     because step 3 sends the person's own password;
//  2. bind as the workspace's service account and search the base DN for
//     exactly one enabled person whose userPrincipalName, sAMAccountName or
//     mail (whichever the workspace allows) is what they typed;
//  3. bind as that entry's DN with the typed password. The directory's
//     answer is the verdict; this package never sees a password hash.
//
// The rules that matter for security:
//
//   - an empty password is refused before anything is sent: an LDAP simple
//     bind with a DN and no password is an "unauthenticated bind" that many
//     servers answer with success;
//   - the typed name is escaped before it reaches the filter, and a search
//     that matches more than one entry is a failure, never "the first one";
//   - the server's certificate is always verified, against the system roots
//     or the CA the workspace pasted;
//   - "wrong password" and "no such person" are one error (ErrInvalidCredentials)
//     so the sign-in page is not a directory of who works there;
//   - a directory that cannot be reached, or refuses the service account,
//     is ErrDirectory: the caller does not count it against the person's
//     lockout, and records it on the integration health page.
//
// Group-to-role mapping and MFA are the caller's: this package reports the
// groups (each as its full DN and its CN) and the department attribute.
package ldapauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-ldap/ldap/v3"
)

// Errors a caller maps to an answer.
var (
	ErrInvalidCredentials = errors.New("ldapauth: invalid username or password")
	ErrDirectory          = errors.New("ldapauth: the directory could not be used")
	ErrNoEmail            = errors.New("ldapauth: the directory has no email address for this account")
)

// Login attributes a workspace may allow.
const (
	LoginUPN  = "upn"
	LoginSAM  = "sam"
	LoginMail = "mail"
)

// Config is one workspace's connection.
type Config struct {
	URL                 string
	StartTLS            bool
	CAPEM               string
	BindDN              string
	BindPassword        string
	BaseDN              string
	LoginAttributes     []string
	DepartmentAttribute string
}

// Validate checks a configuration before it is stored or used. Plain
// ldap:// is accepted only with StartTLS, the same rule directory discovery
// applies (internal/server/discovery/cloud/ldap.go).
func (c Config) Validate() error {
	u, err := url.Parse(strings.TrimSpace(c.URL))
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return errors.New("the address must be ldaps://host:636, or ldap://host:389 with StartTLS")
	}
	switch u.Scheme {
	case "ldaps":
	case "ldap":
		if !c.StartTLS {
			return errors.New("an ldap:// address needs StartTLS: people's passwords must not cross the network in clear")
		}
	default:
		return errors.New("the address must start ldaps:// or ldap://")
	}
	if strings.TrimSpace(c.BaseDN) == "" || strings.TrimSpace(c.BindDN) == "" {
		return errors.New("the base DN and the service account's DN are required")
	}
	if _, err := ldap.ParseDN(c.BaseDN); err != nil {
		return errors.New("the base DN is not a valid DN")
	}
	if _, err := ldap.ParseDN(c.BindDN); err != nil {
		return errors.New("the service account's DN is not a valid DN")
	}
	if len(c.LoginAttributes) == 0 {
		return errors.New("at least one way to type a username (UPN, sAMAccountName or mail) is required")
	}
	for _, a := range c.LoginAttributes {
		if a != LoginUPN && a != LoginSAM && a != LoginMail {
			return fmt.Errorf("unknown login attribute %q", a)
		}
	}
	if c.DepartmentAttribute != "" && !validAttr(c.DepartmentAttribute) {
		return errors.New("the department attribute is not an LDAP attribute name")
	}
	if c.CAPEM != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CAPEM)) {
		return errors.New("the CA certificate is not PEM")
	}
	return nil
}

func validAttr(a string) bool {
	if a == "" || len(a) > 64 {
		return false
	}
	for i, r := range a {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && (r >= '0' && r <= '9' || r == '-')) {
			return false
		}
	}
	return true
}

// Identity is who the directory says signed in.
type Identity struct {
	DN         string
	Email      string
	Name       string
	Department string
	// Groups holds each group the person is in as its full DN and as its
	// CN, lower-cased, for matching against the workspace's mapping.
	Groups []string
}

// Authenticator talks to directories.
type Authenticator struct {
	// TLS overrides the TLS configuration (tests). Nil builds one from the
	// config: the host name and the system roots or the pasted CA.
	TLS *tls.Config
	// Timeout bounds each directory operation; zero is 15 seconds.
	Timeout time.Duration
	// Dialer, when set, is used to connect: the server passes one whose
	// control hook refuses addresses the deployment's reach policy blocks
	// (siem.Reach), so a workspace cannot point the sign-in at the
	// platform's own network. Its Timeout is overridden by Timeout.
	Dialer *net.Dialer
}

// CleanUsername trims what a person typed and refuses what cannot be a
// directory login (empty, very long, control characters).
func CleanUsername(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 256 {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}

// filterFor is the search for one person by what they typed, across the
// allowed attributes, enabled accounts only (AD's ACCOUNTDISABLE bit).
// "CORP\jdoe" is matched as sAMAccountName jdoe.
func filterFor(cfg Config, typed string) string {
	var parts []string
	sam := typed
	if i := strings.LastIndex(typed, `\`); i >= 0 {
		sam = typed[i+1:]
	}
	for _, a := range cfg.LoginAttributes {
		switch a {
		case LoginUPN:
			if strings.Contains(typed, "@") {
				parts = append(parts, "(userPrincipalName="+ldap.EscapeFilter(typed)+")")
			}
		case LoginSAM:
			if !strings.Contains(sam, "@") && sam != "" {
				parts = append(parts, "(sAMAccountName="+ldap.EscapeFilter(sam)+")")
			}
		case LoginMail:
			if strings.Contains(typed, "@") {
				parts = append(parts, "(mail="+ldap.EscapeFilter(typed)+")")
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "(&(objectClass=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|" + strings.Join(parts, "") + "))"
}

func (a *Authenticator) timeout() time.Duration {
	if a.Timeout > 0 {
		return a.Timeout
	}
	return 15 * time.Second
}

func (a *Authenticator) dial(cfg Config) (*ldap.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return nil, err
	}
	tlsCfg := a.TLS
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		if cfg.CAPEM != "" {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM([]byte(cfg.CAPEM))
			tlsCfg.RootCAs = pool
		}
	}
	d := &net.Dialer{}
	if a.Dialer != nil {
		cp := *a.Dialer
		d = &cp
	}
	d.Timeout = a.timeout()
	conn, err := ldap.DialURL(cfg.URL, ldap.DialWithTLSConfig(tlsCfg), ldap.DialWithDialer(d))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(a.timeout())
	if u.Scheme == "ldap" {
		if err := conn.StartTLS(tlsCfg); err != nil {
			conn.Close()
			return nil, fmt.Errorf("the directory refused StartTLS: %w", err)
		}
	}
	return conn, nil
}

// Check connects and binds as the service account, for the settings page's
// "Test connection". It never touches anyone's password.
func (a *Authenticator) Check(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	conn, err := a.dial(cfg)
	if err != nil {
		return fmt.Errorf("%w: could not reach it (%v)", ErrDirectory, scrub(err))
	}
	defer conn.Close()
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return fmt.Errorf("%w: it refused the service account (check its DN and password)", ErrDirectory)
	}
	return nil
}

// Authenticate verifies a person's directory password and reads who they
// are. See the package comment for the rules.
func (a *Authenticator) Authenticate(ctx context.Context, cfg Config, username, password string) (Identity, error) {
	typed, ok := CleanUsername(username)
	if !ok || password == "" || len(password) > 1024 {
		return Identity{}, ErrInvalidCredentials
	}
	if err := cfg.Validate(); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrDirectory, err)
	}
	if cfg.BindPassword == "" {
		return Identity{}, fmt.Errorf("%w: no service account password", ErrDirectory)
	}
	filter := filterFor(cfg, typed)
	if filter == "" {
		return Identity{}, ErrInvalidCredentials
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}

	conn, err := a.dial(cfg)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: could not reach it (%v)", ErrDirectory, scrub(err))
	}
	defer conn.Close()
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return Identity{}, fmt.Errorf("%w: it refused the service account", ErrDirectory)
	}

	dept := cfg.DepartmentAttribute
	attrs := []string{"mail", "userPrincipalName", "displayName", "cn", "memberOf"}
	if dept != "" {
		attrs = append(attrs, dept)
	}
	res, err := conn.Search(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(a.timeout()/time.Second), false, filter, attrs, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return Identity{}, fmt.Errorf("%w: the search failed (%v)", ErrDirectory, scrub(err))
	}
	if res == nil || len(res.Entries) != 1 {
		// None, or more than one: never guess which person was meant.
		return Identity{}, ErrInvalidCredentials
	}
	e := res.Entries[0]

	// The verdict: the directory checks the password itself.
	if err := conn.Bind(e.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			// The account's address comes back with the refusal, so the
			// caller can count the failure against the right console
			// account's lockout whichever name was typed. Never shown.
			return Identity{Email: entryEmail(e)}, ErrInvalidCredentials
		}
		return Identity{}, fmt.Errorf("%w: the password check failed (%v)", ErrDirectory, scrub(err))
	}

	id := Identity{DN: e.DN, Name: firstNonEmpty(e.GetAttributeValue("displayName"), e.GetAttributeValue("cn"))}
	id.Email = entryEmail(e)
	if id.Email == "" {
		return Identity{}, ErrNoEmail
	}
	if dept != "" {
		id.Department = strings.TrimSpace(e.GetAttributeValue(dept))
	}
	groupDNs := e.GetAttributeValues("memberOf")
	// Nested membership (AD's LDAP_MATCHING_RULE_IN_CHAIN), read as the
	// person -- best effort: a directory without the rule keeps memberOf.
	if nested, err := conn.Search(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		500, int(a.timeout()/time.Second), false,
		"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:="+ldap.EscapeFilter(e.DN)+"))",
		[]string{"cn"}, nil)); err == nil {
		for _, g := range nested.Entries {
			groupDNs = append(groupDNs, g.DN)
		}
	}
	id.Groups = groupNames(groupDNs)
	return id, nil
}

// entryEmail is an entry's mail, else its UPN when that is an address.
func entryEmail(e *ldap.Entry) string {
	if m := strings.ToLower(strings.TrimSpace(e.GetAttributeValue("mail"))); m != "" {
		return m
	}
	if upn := strings.ToLower(strings.TrimSpace(e.GetAttributeValue("userPrincipalName"))); strings.Contains(upn, "@") {
		return upn
	}
	return ""
}

// groupNames is each DN lower-cased and its CN lower-cased, de-duplicated.
func groupNames(dns []string) []string {
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, dn := range dns {
		add(dn)
		if parsed, err := ldap.ParseDN(dn); err == nil && len(parsed.RDNs) > 0 {
			for _, at := range parsed.RDNs[0].Attributes {
				if strings.EqualFold(at.Type, "cn") {
					add(at.Value)
				}
			}
		}
	}
	return out
}

// roleRank orders the roles a mapping may grant.
var roleRank = map[string]int{"auditor": 1, "analyst": 2, "admin": 3}

// GroupRole is the highest role any of the person's groups maps to, or ""
// when none does. Keys are compared lower-cased, as a DN or a CN.
func GroupRole(groups []string, mapping map[string]string) string {
	best := ""
	for k, role := range mapping {
		key := strings.ToLower(strings.TrimSpace(k))
		if key == "" || !slices.Contains(groups, key) {
			continue
		}
		if roleRank[role] > roleRank[best] {
			best = role
		}
	}
	return best
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// scrub keeps a dial error's gist and drops anything long.
func scrub(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
