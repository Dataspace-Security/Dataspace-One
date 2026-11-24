package saml_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/saml"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"
)

// A self-signed test IdP: its own key and certificate, metadata naming
// them, and a hand-built Response for each case, signed (or not) with
// goxmldsig exactly the way a real IdP signs.

const idpEntityID = "https://idp.bank.example/metadata"

type testIdP struct {
	key  *rsa.PrivateKey
	cert []byte
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "test idp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &testIdP{key: key, cert: der}
}

func (i *testIdP) GetKeyPair() (*rsa.PrivateKey, []byte, error) { return i.key, i.cert, nil }

func (i *testIdP) metadata() string {
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + idpEntityID + `">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(i.cert) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.bank.example/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`
}

// sign signs el enveloped and moves the Signature to just after Issuer,
// where the schema puts it.
func (i *testIdP) sign(t *testing.T, el *etree.Element) *etree.Element {
	t.Helper()
	ctx := dsig.NewDefaultSigningContext(i)
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		t.Fatal(err)
	}
	signed, err := ctx.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	// SignEnveloped appends the Signature without parenting it, so it is
	// taken out by index.
	sig := signed.RemoveChildAt(len(signed.Child) - 1).(*etree.Element)
	signed.InsertChildAt(1, sig)
	return signed
}

// assertionSpec is one assertion's facts; zero values are the valid case.
type assertionSpec struct {
	id, email, audience, recipient, inResponseTo string
	notBefore, notOnOrAfter, issued              time.Time
	authnContext                                 string
}

type fixture struct {
	svc      *saml.Service
	db       *store.DB
	tenant   store.Tenant
	idp      *testIdP
	slug     string
	sealer   pki.Sealer
	acs, aud string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "saml-"+uuid.NewString()[:8])
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	svc := saml.New(env.DB, sealer, "https://console.example", nil)
	idp := newTestIdP(t)
	key, cert, err := svc.NewSPKeyPair(context.Background(), tenant.Slug)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := saml.ParseIdPMetadata([]byte(idp.metadata()))
	if err != nil {
		t.Fatalf("test metadata: %v", err)
	}
	if err := env.DB.PutSAMLConfig(context.Background(), store.SAMLConfig{
		TenantID: tenant.ID, Enabled: true, IdPMetadata: idp.metadata(), IdPEntityID: ed.EntityID,
		SPKey: key, SPCert: cert, GroupsAttribute: "groups",
	}); err != nil {
		t.Fatal(err)
	}
	return &fixture{svc: svc, db: env.DB, tenant: tenant, idp: idp, slug: tenant.Slug, sealer: sealer,
		acs: svc.ACSURL(tenant.Slug), aud: svc.EntityID(tenant.Slug)}
}

func (f *fixture) start(t *testing.T) string {
	t.Helper()
	res, err := f.svc.Start(context.Background(), f.slug, "/incidents")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.RedirectURL, "https://idp.bank.example/sso?") ||
		!strings.Contains(res.RedirectURL, "SAMLRequest=") || !strings.Contains(res.RedirectURL, "Signature=") {
		t.Errorf("redirect = %s, want a signed request to the IdP", res.RedirectURL)
	}
	return res.RequestID
}

func (f *fixture) spec(requestID string) assertionSpec {
	now := time.Now().UTC()
	return assertionSpec{
		id: "_a" + uuid.NewString(), email: "alice@bank.example", audience: f.aud,
		recipient: f.acs, inResponseTo: requestID,
		notBefore: now.Add(-time.Minute), notOnOrAfter: now.Add(5 * time.Minute), issued: now,
		authnContext: "urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor",
	}
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func assertionXML(s assertionSpec) string {
	return fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" NotOnOrAfter="%s" Recipient="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="%s" SessionIndex="s1"><saml:AuthnContext><saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>DLP-Admins</saml:AttributeValue><saml:AttributeValue>Everyone</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`,
		s.id, ts(s.issued), idpEntityID, s.email, s.inResponseTo, ts(s.notOnOrAfter), s.recipient,
		ts(s.notBefore), ts(s.notOnOrAfter), s.audience, ts(s.issued), s.authnContext, s.email)
}

func parseEl(t *testing.T, xml string) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

// response wraps assertion elements in a Response; signResponse signs the
// Response envelope too.
func (f *fixture) response(t *testing.T, requestID string, signResponse bool, assertions ...*etree.Element) string {
	t.Helper()
	resp := parseEl(t, fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r%s" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s"><saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`,
		uuid.NewString(), ts(time.Now()), f.acs, requestID, idpEntityID))
	for _, a := range assertions {
		resp.AddChild(a)
	}
	if signResponse {
		resp = f.idp.sign(t, resp)
	}
	doc := etree.NewDocument()
	doc.SetRoot(resp)
	out, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString([]byte(out))
}

func (f *fixture) signedAssertion(t *testing.T, s assertionSpec) *etree.Element {
	return f.idp.sign(t, parseEl(t, assertionXML(s)))
}

func TestValidSignedAssertionSignsIn(t *testing.T) {
	f := newFixture(t)
	req := f.start(t)
	id, err := f.svc.Complete(context.Background(), f.slug, req, f.response(t, req, false, f.signedAssertion(t, f.spec(req))))
	if err != nil {
		t.Fatalf("valid response refused: %v", err)
	}
	if id.TenantID != f.tenant.ID || id.Email != "alice@bank.example" || id.RedirectTo != "/incidents" || !id.MFA {
		t.Errorf("identity = %+v", id)
	}
	if len(id.Groups) != 2 || id.Groups[0] != "DLP-Admins" {
		t.Errorf("groups = %v", id.Groups)
	}
}

func TestSignedResponseAndSignedAssertionSignsIn(t *testing.T) {
	f := newFixture(t)
	req := f.start(t)
	if _, err := f.svc.Complete(context.Background(), f.slug, req,
		f.response(t, req, true, f.signedAssertion(t, f.spec(req)))); err != nil {
		t.Fatalf("doubly signed response refused: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]func(f *fixture, t *testing.T, req string) string{
		"expired": func(f *fixture, t *testing.T, req string) string {
			s := f.spec(req)
			past := time.Now().Add(-2 * time.Hour)
			s.issued, s.notBefore, s.notOnOrAfter = past, past, past.Add(5*time.Minute)
			return f.response(t, req, false, f.signedAssertion(t, s))
		},
		"not yet valid": func(f *fixture, t *testing.T, req string) string {
			s := f.spec(req)
			s.notBefore = time.Now().Add(time.Hour)
			return f.response(t, req, false, f.signedAssertion(t, s))
		},
		"wrong audience": func(f *fixture, t *testing.T, req string) string {
			s := f.spec(req)
			s.audience = "https://some-other-sp.example/metadata"
			return f.response(t, req, false, f.signedAssertion(t, s))
		},
		"wrong recipient": func(f *fixture, t *testing.T, req string) string {
			s := f.spec(req)
			s.recipient = "https://evil.example/acs"
			return f.response(t, req, false, f.signedAssertion(t, s))
		},
		"answers another request": func(f *fixture, t *testing.T, req string) string {
			s := f.spec("_someone-elses-request")
			return f.response(t, "_someone-elses-request", false, f.signedAssertion(t, s))
		},
		"unsigned": func(f *fixture, t *testing.T, req string) string {
			return f.response(t, req, false, parseEl(t, assertionXML(f.spec(req))))
		},
		"signed response, unsigned assertion": func(f *fixture, t *testing.T, req string) string {
			return f.response(t, req, true, parseEl(t, assertionXML(f.spec(req))))
		},
		"signed by another key": func(f *fixture, t *testing.T, req string) string {
			other := newTestIdP(t)
			return f.response(t, req, false, other.sign(t, parseEl(t, assertionXML(f.spec(req)))))
		},
		"tampered after signing": func(f *fixture, t *testing.T, req string) string {
			a := f.signedAssertion(t, f.spec(req))
			for _, v := range a.FindElements(".//AttributeValue") {
				if v.Text() == "alice@bank.example" {
					v.SetText("mallory@bank.example")
				}
			}
			a.FindElement(".//NameID").SetText("mallory@bank.example")
			return f.response(t, req, false, a)
		},
		// Signature wrapping, the classic: an attacker's assertion carries
		// the genuine signature, with the genuine signed assertion hidden
		// inside it so the digest still has something to match.
		"signature wrapping (nested)": func(f *fixture, t *testing.T, req string) string {
			genuine := f.signedAssertion(t, f.spec(req))
			evilSpec := f.spec(req)
			evilSpec.id, evilSpec.email = "_evil", "mallory@bank.example"
			evil := parseEl(t, assertionXML(evilSpec))
			sig := genuine.SelectElement("Signature").Copy()
			evil.InsertChildAt(1, sig)
			evil.FindElement("./Subject").AddChild(genuine)
			return f.response(t, req, false, evil)
		},
		// ...and the sibling variant: the attacker's unsigned assertion
		// first, the genuine one after it.
		"signature wrapping (sibling)": func(f *fixture, t *testing.T, req string) string {
			genuine := f.signedAssertion(t, f.spec(req))
			evilSpec := f.spec(req)
			evilSpec.id, evilSpec.email = "_evil", "mallory@bank.example"
			return f.response(t, req, false, parseEl(t, assertionXML(evilSpec)), genuine)
		},
		// The same, inside a signed Response: the Response signature
		// covers both, so only the assertion-signature rule stops the
		// unsigned one being read first.
		"signed response wrapping an unsigned first assertion": func(f *fixture, t *testing.T, req string) string {
			genuine := f.signedAssertion(t, f.spec(req))
			evilSpec := f.spec(req)
			evilSpec.id, evilSpec.email = "_evil", "mallory@bank.example"
			return f.response(t, req, true, parseEl(t, assertionXML(evilSpec)), genuine)
		},
		"not base64": func(f *fixture, t *testing.T, req string) string { return "%%%not-base64%%%" },
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			req := f.start(t)
			id, err := f.svc.Complete(context.Background(), f.slug, req, build(f, t, req))
			if err == nil {
				t.Fatalf("accepted: %+v", id)
			}
			if !errors.Is(err, saml.ErrRejected) {
				t.Errorf("err = %v, want ErrRejected", err)
			}
			t.Logf("refused: %v", err)
			if id.Email != "" {
				t.Errorf("an identity came back with the refusal: %+v", id)
			}
		})
	}
}

func TestReplayedResponseIsRefused(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req := f.start(t)
	body := f.response(t, req, false, f.signedAssertion(t, f.spec(req)))
	if _, err := f.svc.Complete(ctx, f.slug, req, body); err != nil {
		t.Fatal(err)
	}

	// The same post again: the request it answered is spent.
	if _, err := f.svc.Complete(ctx, f.slug, req, body); !errors.Is(err, saml.ErrRejected) {
		t.Errorf("replay with the spent request: %v", err)
	}

	// Even with the request somehow open again, the assertion id is
	// recorded: the replay check stands on its own.
	if err := f.db.PutCeremony(ctx, f.tenant.ID, store.Ceremony{
		ID: req, Kind: store.CeremonySAMLRequest, Data: []byte("/"), ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.Complete(ctx, f.slug, req, body)
	if !errors.Is(err, saml.ErrRejected) || !strings.Contains(err.Error(), "already been used") {
		t.Errorf("replayed assertion: %v, want refused as already used", err)
	}
}

func TestIdPInitiatedAndUnknownRequestsAreRefused(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := f.spec("")
	body := f.response(t, "", false, f.signedAssertion(t, s))
	if _, err := f.svc.Complete(ctx, f.slug, "", body); !errors.Is(err, saml.ErrRejected) {
		t.Errorf("IdP-initiated: %v", err)
	}
	if _, err := f.svc.Complete(ctx, f.slug, "_never-issued", body); !errors.Is(err, saml.ErrRejected) {
		t.Errorf("unknown request: %v", err)
	}
}

func TestDisabledOrMissingConfiguration(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.svc.Start(ctx, "no-such-"+uuid.NewString(), "/"); !errors.Is(err, saml.ErrNotConfigured) {
		t.Errorf("unknown workspace: %v", err)
	}
	cfg, err := f.db.SAMLConfigByTenant(ctx, f.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enabled = false
	if err := f.db.PutSAMLConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Start(ctx, f.slug, "/"); !errors.Is(err, saml.ErrNotConfigured) {
		t.Errorf("switched off: %v", err)
	}
	if (&saml.Service{}).Ready() || saml.New(f.db, nil, "https://x", nil).Ready() || saml.New(f.db, f.sealer, "", nil).Ready() {
		t.Error("ready without a sealer or an address")
	}
}

func TestDomainRestriction(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cfg, _ := f.db.SAMLConfigByTenant(ctx, f.tenant.ID)
	cfg.AllowedDomains = []string{"other.example"}
	if err := f.db.PutSAMLConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	req := f.start(t)
	if _, err := f.svc.Complete(ctx, f.slug, req, f.response(t, req, false, f.signedAssertion(t, f.spec(req)))); !errors.Is(err, saml.ErrRejected) {
		t.Errorf("an address outside the allowed domains signed in: %v", err)
	}
}

func TestMetadataIsServedAndParses(t *testing.T) {
	f := newFixture(t)
	body, err := f.svc.Metadata(context.Background(), f.slug)
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	for _, want := range []string{f.aud, f.acs, "X509Certificate", "SPSSODescriptor"} {
		if !strings.Contains(s, want) {
			t.Errorf("metadata lacks %q", want)
		}
	}
}

func TestParseIdPMetadataRefusals(t *testing.T) {
	idp := newTestIdP(t)
	good := idp.metadata()
	for name, raw := range map[string]string{
		"not xml":     "nope",
		"no sso":      strings.Replace(good, "SingleSignOnService", "ArtifactResolutionService", 1),
		"http sso":    strings.Replace(good, "https://idp.bank.example/sso", "http://idp.bank.example/sso", 1),
		"no cert":     strings.Replace(good, "X509Certificate", "X509SubjectName", 2),
		"sp metadata": strings.ReplaceAll(good, "IDPSSODescriptor", "SPSSODescriptor"),
	} {
		if _, err := saml.ParseIdPMetadata([]byte(raw)); !errors.Is(err, saml.ErrBadMetadata) {
			t.Errorf("%s: err = %v, want ErrBadMetadata", name, err)
		}
	}
	sum := saml.Summarise(good)
	if sum.EntityID != idpEntityID || sum.SSOURL != "https://idp.bank.example/sso" || sum.CertExpiresAt == nil {
		t.Errorf("summary = %+v", sum)
	}
}

func TestHelpers(t *testing.T) {
	mapping := map[string]string{"DLP-Admins": "admin", "DLP-Auditors": "auditor"}
	if got := saml.GroupRole([]string{"dlp-auditors", "dlp-admins"}, mapping); got != "admin" {
		t.Errorf("GroupRole = %q, want the highest mapped role", got)
	}
	if got := saml.GroupRole([]string{"Everyone"}, mapping); got != "" {
		t.Errorf("GroupRole for no match = %q", got)
	}
	for in, want := range map[string]string{
		"/incidents": "/incidents", "": "/", "//evil.example": "/", "https://evil.example": "/",
		"/\\evil.example": "/", "relative": "/",
	} {
		if got := saml.SafeRedirect(in); got != want {
			t.Errorf("SafeRedirect(%q) = %q, want %q", in, got, want)
		}
	}
	if !saml.MFAMethodReference("MFA") || !saml.MFAMethodReference("hwk") || saml.MFAMethodReference("pwd") {
		t.Error("MFAMethodReference")
	}
}
