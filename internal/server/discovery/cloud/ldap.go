package cloud

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/discovery"
	"github.com/go-ldap/ldap/v3"
)

// KindLDAP is on-premises Active Directory (or any LDAP directory with AD's
// computer and group shapes), read over LDAPS or LDAP with StartTLS.
const KindLDAP = "ldap"

// ldapPageSize is the paged-search size; AD's default MaxPageSize is 1000.
const ldapPageSize = 500

// checkLDAPConfig validates an LDAP connection. Plain ldap:// is accepted only
// with StartTLS: a simple bind sends the password, and it must not cross the
// network in clear.
func (c Config) checkLDAP() error {
	u, err := url.Parse(strings.TrimSpace(c.LDAPURL))
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return errors.New("cloud: ldap_url must be ldaps://host:636 or ldap://host:389 with start_tls")
	}
	switch u.Scheme {
	case "ldaps":
	case "ldap":
		if !c.StartTLS {
			return errors.New("cloud: an ldap:// address needs start_tls; the bind password must not cross the network in clear")
		}
	default:
		return errors.New("cloud: ldap_url must be ldaps:// or ldap://")
	}
	if strings.TrimSpace(c.BaseDN) == "" || strings.TrimSpace(c.BindDN) == "" {
		return errors.New("cloud: base_dn and bind_dn are required")
	}
	if c.CAPEM != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CAPEM)) {
			return errors.New("cloud: ca_pem is not a PEM certificate")
		}
	}
	return nil
}

// ldapConn dials, secures and binds. The server's certificate is always
// verified, against the system roots or the connection's own CA.
func (r *Reader) ldapConn(cfg Config, password string) (*ldap.Conn, error) {
	u, _ := url.Parse(strings.TrimSpace(cfg.LDAPURL))
	tlsCfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(cfg.CAPEM))
		tlsCfg.RootCAs = pool
	}
	if r.ldapTLS != nil {
		tlsCfg = r.ldapTLS
	}
	conn, err := ldap.DialURL(cfg.LDAPURL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("cloud: could not reach the directory: %v", scrub(err))
	}
	conn.SetTimeout(60 * time.Second)
	if u.Scheme == "ldap" {
		if err := conn.StartTLS(tlsCfg); err != nil {
			conn.Close()
			return nil, fmt.Errorf("cloud: the directory refused StartTLS: %v", err)
		}
	}
	if err := conn.Bind(cfg.BindDN, password); err != nil {
		conn.Close()
		return nil, errors.New("cloud: the directory refused the bind (check bind_dn and the password)")
	}
	return conn, nil
}

// readLDAP lists enabled computer accounts. Department is the computer's
// first OU (OU=Finance,OU=Workstations,... reads Finance); location the
// account's location attribute.
func (r *Reader) readLDAP(ctx context.Context, cfg Config, password string) ([]discovery.Asset, error) {
	conn, err := r.ldapConn(cfg, password)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// userAccountControl bit 2 (ACCOUNTDISABLE) excluded.
	req := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
		[]string{"cn", "dNSHostName", "operatingSystem", "operatingSystemVersion", "objectGUID", "location", "distinguishedName"}, nil)
	res, err := conn.SearchWithPaging(req, ldapPageSize)
	if err != nil {
		return nil, fmt.Errorf("cloud: the directory search failed: %v", err)
	}
	var out []discovery.Asset
	for _, e := range res.Entries {
		name := e.GetAttributeValue("dNSHostName")
		if name == "" {
			name = e.GetAttributeValue("cn")
		}
		ref := e.GetAttributeValue("distinguishedName")
		if guid := e.GetRawAttributeValue("objectGUID"); len(guid) == 16 {
			ref = fmt.Sprintf("%x", guid)
		}
		out = append(out, discovery.Asset{SourceRef: ref, Hostname: name,
			OS:         strings.TrimSpace(e.GetAttributeValue("operatingSystem") + " " + e.GetAttributeValue("operatingSystemVersion")),
			Department: firstOU(e.DN), Location: e.GetAttributeValue("location")})
		if len(out) >= MaxAssets {
			break
		}
	}
	return out, nil
}

// firstOU is the nearest organisational unit in a DN.
func firstOU(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	for _, rdn := range parsed.RDNs {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, "OU") {
				return a.Value
			}
		}
	}
	return ""
}

// DirectoryGroup is one group a directory sync read: its stable id there,
// its name, and its members' addresses (nested membership included).
type DirectoryGroup struct {
	ExternalID string
	Name       string
	Members    []string
}

// Bounds on a group read.
const (
	MaxSyncGroups      = 500
	MaxMembersPerGroup = 50000
	maxGroupNameLength = 256
)

// ReadGroups lists a directory's groups for sync: security groups whose name
// starts with the connection's group_prefix (all of them when empty), up to
// MaxSyncGroups, each with its members' email addresses.
func (r *Reader) ReadGroups(ctx context.Context, kind string, cfg Config, secret []byte) ([]DirectoryGroup, error) {
	if err := cfg.Validate(kind); err != nil {
		return nil, err
	}
	switch kind {
	case KindLDAP:
		return r.ldapGroups(cfg, string(secret))
	case KindEntra:
		return r.entraGroups(ctx, cfg, string(secret))
	}
	return nil, fmt.Errorf("cloud: %s has no groups to sync", kind)
}

func (r *Reader) ldapGroups(cfg Config, password string) ([]DirectoryGroup, error) {
	conn, err := r.ldapConn(cfg, password)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	filter := "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648))" // security groups
	if p := strings.TrimSpace(cfg.GroupPrefix); p != "" {
		filter = "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648)(cn=" + ldap.EscapeFilter(p) + "*))"
	}
	res, err := conn.SearchWithPaging(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{"cn", "objectGUID", "distinguishedName"}, nil), ldapPageSize)
	if err != nil {
		return nil, fmt.Errorf("cloud: the group search failed: %v", err)
	}
	var out []DirectoryGroup
	for _, g := range res.Entries {
		if len(out) >= MaxSyncGroups {
			break
		}
		ext := g.DN
		if guid := g.GetRawAttributeValue("objectGUID"); len(guid) == 16 {
			ext = fmt.Sprintf("%x", guid)
		}
		// Transitive membership (LDAP_MATCHING_RULE_IN_CHAIN), enabled users.
		mres, err := conn.SearchWithPaging(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
			"(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(memberOf:1.2.840.113556.1.4.1941:="+ldap.EscapeFilter(g.DN)+"))",
			[]string{"mail", "userPrincipalName"}, nil), ldapPageSize)
		if err != nil {
			return nil, fmt.Errorf("cloud: reading the members of %s failed: %v", g.GetAttributeValue("cn"), err)
		}
		grp := DirectoryGroup{ExternalID: ext, Name: truncate(g.GetAttributeValue("cn"), maxGroupNameLength)}
		for _, m := range mres.Entries {
			addr := m.GetAttributeValue("mail")
			if addr == "" {
				addr = m.GetAttributeValue("userPrincipalName")
			}
			if addr != "" && len(grp.Members) < MaxMembersPerGroup {
				grp.Members = append(grp.Members, strings.ToLower(strings.TrimSpace(addr)))
			}
		}
		out = append(out, grp)
	}
	return out, nil
}

// entraGroups lists Entra ID security groups and their transitive user
// members, by mail or user principal name. Needs Group.Read.All and
// User.Read.All (application permissions).
func (r *Reader) entraGroups(ctx context.Context, cfg Config, secret string) ([]DirectoryGroup, error) {
	graph := r.host("graph", "https://graph.microsoft.com")
	ctx = withClient(ctx, r.client())
	c := r.microsoftClient(ctx, cfg, secret, graph+"/.default").Client(ctx)
	filter := "securityEnabled eq true"
	if p := strings.TrimSpace(cfg.GroupPrefix); p != "" {
		filter += " and startswith(displayName,'" + strings.ReplaceAll(p, "'", "''") + "')"
	}
	next := graph + "/v1.0/groups?$select=id,displayName&$top=999&$filter=" + url.QueryEscape(filter)
	var out []DirectoryGroup
	for pages := 0; next != "" && pages < MaxPages && len(out) < MaxSyncGroups; pages++ {
		var body struct {
			Value []struct {
				ID          string `json:"id"`
				DisplayName string `json:"displayName"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := r.getJSON(ctx, c, next, nil, &body); err != nil {
			return nil, err
		}
		for _, g := range body.Value {
			if len(out) >= MaxSyncGroups {
				break
			}
			grp := DirectoryGroup{ExternalID: g.ID, Name: truncate(g.DisplayName, maxGroupNameLength)}
			mnext := graph + "/v1.0/groups/" + url.PathEscape(g.ID) + "/transitiveMembers/microsoft.graph.user?$select=mail,userPrincipalName&$top=999"
			for mp := 0; mnext != "" && mp < MaxPages; mp++ {
				var members struct {
					Value []struct {
						Mail string `json:"mail"`
						UPN  string `json:"userPrincipalName"`
					} `json:"value"`
					Next string `json:"@odata.nextLink"`
				}
				if err := r.getJSON(ctx, c, mnext, nil, &members); err != nil {
					return nil, err
				}
				for _, m := range members.Value {
					addr := m.Mail
					if addr == "" {
						addr = m.UPN
					}
					if addr != "" && len(grp.Members) < MaxMembersPerGroup {
						grp.Members = append(grp.Members, strings.ToLower(strings.TrimSpace(addr)))
					}
				}
				mnext = members.Next
				if mnext != "" && !sameHost(mnext, graph) {
					mnext = ""
				}
			}
			out = append(out, grp)
		}
		next = body.Next
		if next != "" && !sameHost(next, graph) {
			next = ""
		}
	}
	return out, nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
