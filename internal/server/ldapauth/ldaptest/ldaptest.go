// Package ldaptest is an in-process LDAPS server for tests: enough of the
// protocol (simple bind, search, unbind) to exercise a search-then-bind
// sign-in against something that speaks real LDAP over real TLS, without a
// directory in the test environment.
//
// It is not a directory. A search answers the people whose
// userPrincipalName, sAMAccountName or mail appears as an equality in the
// filter, and a nested-group search (member:...1941:=DN) the groups listed
// for that DN. That is what internal/server/ldapauth asks, and a test that
// needs more should grow this deliberately.
package ldaptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Person is one directory entry.
type Person struct {
	DN         string
	UPN        string
	SAM        string
	Mail       string
	Name       string
	Department string
	Password   string
	MemberOf   []string
	// Nested is groups reached only through other groups; returned to the
	// in-chain search, not in memberOf.
	Nested []string
}

// Server is a running fake directory.
type Server struct {
	URL   string
	CAPEM string
	// ServiceDN and ServicePassword are the account a client binds as to
	// search.
	ServiceDN       string
	ServicePassword string

	mu     sync.Mutex
	people []Person
	binds  []string
	ln     net.Listener
}

// Start runs a server on 127.0.0.1 over LDAPS until the test ends.
func Start(t testing.TB, people ...Person) *Server {
	t.Helper()
	cert, caPEM := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		URL: "ldaps://" + ln.Addr().String(), CAPEM: caPEM,
		ServiceDN: "CN=svc-dss,OU=Service,DC=corp,DC=example", ServicePassword: "service-secret",
		people: people, ln: ln,
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

// SetPassword changes a person's password (a test of a changed password).
func (s *Server) SetPassword(dn, pw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.people {
		if s.people[i].DN == dn {
			s.people[i].Password = pw
		}
	}
}

// Binds is every DN a client bound as, in order.
func (s *Server) Binds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.binds...)
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	for {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			if len(op.Children) < 3 {
				return
			}
			dn, _ := op.Children[1].Value.(string)
			pw := op.Children[2].Data.String()
			code := ldap.LDAPResultInvalidCredentials
			if s.checkBind(dn, pw) {
				code = ldap.LDAPResultSuccess
			}
			if !s.write(c, id, result(ldap.ApplicationBindResponse, code)) {
				return
			}
		case ldap.ApplicationSearchRequest:
			if len(op.Children) < 8 {
				return
			}
			filter, err := ldap.DecompileFilter(op.Children[6])
			if err != nil {
				_ = s.write(c, id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError))
				return
			}
			for _, e := range s.search(filter) {
				if !s.write(c, id, e) {
					return
				}
			}
			if !s.write(c, id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)) {
				return
			}
		case ldap.ApplicationUnbindRequest:
			return
		default:
			_ = s.write(c, id, result(ldap.ApplicationExtendedResponse, ldap.LDAPResultUnwillingToPerform))
			return
		}
	}
}

func (s *Server) checkBind(dn, pw string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.binds = append(s.binds, dn)
	if pw == "" {
		// A real directory may answer an unauthenticated bind with
		// success; this one refuses, so a client that relied on that
		// would be caught by its own test, not by a directory.
		return false
	}
	if strings.EqualFold(dn, s.ServiceDN) {
		return pw == s.ServicePassword
	}
	for _, p := range s.people {
		if strings.EqualFold(dn, p.DN) {
			return pw == p.Password
		}
	}
	return false
}

func (s *Server) search(filter string) []*ber.Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*ber.Packet
	if i := strings.Index(filter, "member:1.2.840.113556.1.4.1941:="); i >= 0 {
		dn := filter[i+len("member:1.2.840.113556.1.4.1941:="):]
		dn = strings.TrimRight(dn, ")")
		dn = unescape(dn)
		for _, p := range s.people {
			if strings.EqualFold(p.DN, dn) {
				for _, g := range append(append([]string(nil), p.MemberOf...), p.Nested...) {
					out = append(out, entry(g, map[string][]string{"cn": {cnOf(g)}}))
				}
			}
		}
		return out
	}
	for _, p := range s.people {
		match := false
		for attr, v := range map[string]string{"userPrincipalName": p.UPN, "sAMAccountName": p.SAM, "mail": p.Mail} {
			if v != "" && strings.Contains(strings.ToLower(filter), strings.ToLower("("+attr+"="+ldap.EscapeFilter(v)+")")) {
				match = true
			}
		}
		if !match {
			continue
		}
		attrs := map[string][]string{"cn": {p.Name}, "displayName": {p.Name}}
		if p.Mail != "" {
			attrs["mail"] = []string{p.Mail}
		}
		if p.UPN != "" {
			attrs["userPrincipalName"] = []string{p.UPN}
		}
		if p.Department != "" {
			attrs["department"] = []string{p.Department}
		}
		if len(p.MemberOf) > 0 {
			attrs["memberOf"] = p.MemberOf
		}
		out = append(out, entry(p.DN, attrs))
	}
	return out
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+2 < len(s) {
			var v byte
			for _, h := range s[i+1 : i+3] {
				v <<= 4
				switch {
				case h >= '0' && h <= '9':
					v |= byte(h - '0')
				case h >= 'a' && h <= 'f':
					v |= byte(h-'a') + 10
				case h >= 'A' && h <= 'F':
					v |= byte(h-'A') + 10
				}
			}
			b.WriteByte(v)
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func cnOf(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 {
		return dn
	}
	return parsed.RDNs[0].Attributes[0].Value
}

func (s *Server) write(c net.Conn, id int64, op *ber.Packet) bool {
	msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	msg.AppendChild(op)
	_, err := c.Write(msg.Bytes())
	return err == nil
}

func result(tag ber.Tag, code int) *ber.Packet {
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Result")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "resultCode"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	return r
}

func entry(dn string, attrs map[string][]string) *ber.Packet {
	e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "Entry")
	e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "objectName"))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
	for name, vals := range attrs {
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attribute")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		for _, v := range vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "val"))
		}
		a.AppendChild(set)
		list.AppendChild(a)
	}
	e.AppendChild(list)
	return e
}

// selfSigned is a certificate for 127.0.0.1 and its PEM, which the client
// is given as the workspace's CA: verification is on, as in production.
func selfSigned(t testing.TB) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ldaptest"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
