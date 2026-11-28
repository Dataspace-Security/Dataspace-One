package api_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAML through the HTTP surface: configuration, the SP metadata endpoint,
// start, and the ACS creating a session -- with JIT provisioning following
// the workspace's rules. The protocol refusals (expired, wrong audience,
// unsigned, replayed, wrapped) are internal/server/saml's tests.

const samlIdPEntity = "https://idp.alpha.example/metadata"

type samlIdP struct {
	key  *rsa.PrivateKey
	cert []byte
	// mfa makes the assertion say the person used a second factor.
	mfa bool
}

func (i *samlIdP) authnContext() string {
	if i.mfa {
		return "urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor"
	}
	return "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
}

func newSAMLIdP(t *testing.T) *samlIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &samlIdP{key: key, cert: der}
}

func (i *samlIdP) GetKeyPair() (*rsa.PrivateKey, []byte, error) { return i.key, i.cert, nil }

func (i *samlIdP) metadata() string {
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + samlIdPEntity + `"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(i.cert) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.alpha.example/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
}

// response is a signed-assertion Response for one person and request.
func (i *samlIdP) response(t *testing.T, acs, audience, requestID, email string, groups ...string) string {
	t.Helper()
	now := time.Now().UTC()
	f := func(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05Z") }
	var groupValues strings.Builder
	for _, g := range groups {
		groupValues.WriteString("<saml:AttributeValue>" + g + "</saml:AttributeValue>")
	}
	assertion := fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a%s" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID>%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" NotOnOrAfter="%s" Recipient="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute><saml:Attribute Name="memberOf">%s</saml:Attribute></saml:AttributeStatement></saml:Assertion>`,
		uuid.NewString(), f(0), samlIdPEntity, email, requestID, f(5*time.Minute), acs,
		f(-time.Minute), f(5*time.Minute), audience, f(0), i.authnContext(), email, groupValues.String())
	doc := etree.NewDocument()
	if err := doc.ReadFromString(assertion); err != nil {
		t.Fatal(err)
	}
	ctx := dsig.NewDefaultSigningContext(i)
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	sig := signed.RemoveChildAt(len(signed.Child) - 1).(*etree.Element)
	signed.InsertChildAt(1, sig)

	resp := etree.NewDocument()
	if err := resp.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r%s" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s"><saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`,
		uuid.NewString(), f(0), acs, requestID, samlIdPEntity)); err != nil {
		t.Fatal(err)
	}
	resp.Root().AddChild(signed)
	out, err := resp.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString([]byte(out))
}

func samlFixture(t *testing.T) (*fixture, *samlIdP) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.ConsoleURL = consoleOrigin })
	return f, newSAMLIdP(t)
}

func (f *fixture) configureSAML(t *testing.T, idp *samlIdP, extra map[string]any) map[string]any {
	t.Helper()
	// The save is owner-only, so the fixture's save is an owner save.
	return f.samlOwnerSave(t, idp, extra)
}

// samlOwnerSave saves the SAML configuration the way the owner can: a fresh
// second factor and a typed reason. The save is owner-only and always mints
// the break-glass code and returns it; an admin's save of the same
// configuration is refused outright (403), so no test can observe an
// admin-completed save.
func (f *fixture) samlOwnerSave(t *testing.T, idp *samlIdP, extra map[string]any) map[string]any {
	t.Helper()
	body := map[string]any{"metadata_xml": idp.metadata(), "groups_attribute": "memberOf", "email_attribute": "mail"}
	for k, v := range extra {
		body[k] = v
	}
	rec := f.idReq(t, http.MethodPut, "/api/v1/auth/saml/config", f.ssoSession(t), body, reason(goodReason))
	if rec.Code != http.StatusOK {
		t.Fatalf("configure SAML (owner) = %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

// samlSignIn runs start and the ACS, returning the ACS response.
func (f *fixture) samlSignIn(t *testing.T, idp *samlIdP, email string, groups ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/saml/start?tenant="+f.tenantA.Slug+"&redirect_to=/incidents", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	// A source of its own, so the per-source sign-in throttle counts this
	// test alone.
	source := "test-" + uuid.NewString()
	req.Header.Set("X-Forwarded-For", source)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "https://idp.alpha.example/sso?") {
		t.Fatalf("start = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	var reqCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "dlp_saml" {
			reqCookie = c
		}
	}
	if reqCookie == nil || !reqCookie.HttpOnly || reqCookie.SameSite != http.SameSiteNoneMode || !reqCookie.Secure {
		t.Fatalf("request cookie = %+v, want httpOnly, Secure, SameSite=None", reqCookie)
	}
	acs := consoleOrigin + "/api/v1/auth/saml/" + f.tenantA.Slug + "/acs"
	audience := consoleOrigin + "/api/v1/auth/saml/" + f.tenantA.Slug + "/metadata"
	form := url.Values{"SAMLResponse": {idp.response(t, acs, audience, reqCookie.Value, email, groups...)}}
	post := httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/"+f.tenantA.Slug+"/acs", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("X-Forwarded-Proto", "https")
	post.AddCookie(reqCookie)
	post.Header.Set("X-Forwarded-For", source)
	out := httptest.NewRecorder()
	f.server.ServeHTTP(out, post)
	return out
}

func sessionCookieOf(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == api.SessionCookie && c.Value != "" {
			return c
		}
	}
	return nil
}

func TestSAMLConfigurationAndMetadata(t *testing.T) {
	f, idp := samlFixture(t)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/auth/saml/config", "token-a-analyst",
		map[string]any{"metadata_xml": idp.metadata()}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst configures SAML = %d", rec.Code)
	}
	// The save is owner-only, so an admin's attempts are refused before the
	// body is even read: the "owner via a group" escalation (an admin maps a
	// group to owner, then signs in through an IdP they control) dies at the
	// gate, not the role check.
	for name, body := range map[string]map[string]any{
		"no metadata":           {},
		"broken metadata":       {"metadata_xml": "<nope/>"},
		"owner via a group":     {"metadata_xml": idp.metadata(), "group_roles": map[string]string{"Admins": "owner"}},
		"unknown role":          {"metadata_xml": idp.metadata(), "default_role": "superuser"},
		"http metadata URL":     {"metadata_url": "http://idp.alpha.example/metadata"},
		"loopback metadata URL": {"metadata_url": "https://127.0.0.1/metadata"},
	} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/auth/saml/config", "token-a", body); rec.Code != http.StatusForbidden {
			t.Errorf("admin %s = %d %s, want 403", name, rec.Code, rec.Body)
		}
	}
	// The owner's save is still validated: the gate does not loosen the checks.
	for name, body := range map[string]map[string]any{
		"no metadata":           {},
		"broken metadata":       {"metadata_xml": "<nope/>"},
		"unknown role":          {"metadata_xml": idp.metadata(), "default_role": "superuser"},
		"http metadata URL":     {"metadata_url": "http://idp.alpha.example/metadata"},
		"loopback metadata URL": {"metadata_url": "https://127.0.0.1/metadata"},
	} {
		if rec := f.idReq(t, http.MethodPut, "/api/v1/auth/saml/config", f.ssoSession(t), body, reason(goodReason)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body)
		}
	}

	got := f.configureSAML(t, idp, nil)
	if got["idp_entity_id"] != samlIdPEntity || got["idp_sso_url"] != "https://idp.alpha.example/sso" ||
		got["sp_acs_url"] != consoleOrigin+"/api/v1/auth/saml/"+f.tenantA.Slug+"/acs" || got["idp_cert_expires_at"] == nil {
		t.Errorf("config = %v", got)
	}
	if len(f.auditDetails(t, "saml.configure")) != 1 {
		t.Error("configuring SAML is not audited")
	}

	rec := f.do(t, http.MethodGet, "/api/v1/auth/saml/"+f.tenantA.Slug+"/metadata", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "AssertionConsumerService") {
		t.Errorf("SP metadata = %d %s", rec.Code, rec.Body)
	}
	methods := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/methods?tenant="+f.tenantA.Slug, "").Body)
	if methods["saml"] != true {
		t.Errorf("methods = %v", methods)
	}

	// Removing SSO is owner-only, as saving it is: an admin who cannot set
	// the IdP must not be able to take it away from everyone, owner included.
	if rec := f.do(t, http.MethodDelete, "/api/v1/auth/saml/config", "token-a"); rec.Code != http.StatusForbidden {
		t.Errorf("admin delete = %d, want 403", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/auth/saml/"+f.tenantA.Slug+"/metadata", ""); rec.Code != http.StatusOK {
		t.Errorf("metadata after a refused delete = %d, want the IdP still configured", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "saml.remove")); n != 0 {
		t.Errorf("a refused delete wrote %d saml.remove rows", n)
	}
	if rec := f.idReq(t, http.MethodDelete, "/api/v1/auth/saml/config", f.ssoSession(t), nil, reason(goodReason)); rec.Code != http.StatusOK {
		t.Errorf("owner delete = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/auth/saml/"+f.tenantA.Slug+"/metadata", ""); rec.Code != http.StatusNotFound {
		t.Errorf("metadata after delete = %d", rec.Code)
	}
}

func TestSAMLSignInForAnExistingMember(t *testing.T) {
	f, idp := samlFixture(t)
	f.configureSAML(t, idp, nil)
	rec := f.samlSignIn(t, idp, "analyst@alpha.example")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/incidents" {
		t.Fatalf("ACS = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	cookie := sessionCookieOf(rec)
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "dlp_saml" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("the request cookie was not cleared")
	}
	s := f.sessionInfo(t, cookie)
	if s["email"] != "analyst@alpha.example" || s["auth_method"] != "saml" {
		t.Errorf("session = %v", s)
	}
}

func TestSAMLProvisioningFollowsTheWorkspaceRules(t *testing.T) {
	f, idp := samlFixture(t)
	f.configureSAML(t, idp, nil)

	// Provisioning off: an unknown person is turned away.
	rec := f.samlSignIn(t, idp, "newcomer@alpha.example", "DLP-Admins")
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/?sso_error=") || sessionCookieOf(rec) != nil {
		t.Fatalf("unknown person without provisioning = %d %s", rec.Code, loc)
	}

	// On, with a group mapping: created with the mapped role.
	f.configureSAML(t, idp, map[string]any{
		"provision_users": true, "default_role": "auditor",
		"group_roles": map[string]string{"DLP-Admins": "admin"},
	})
	rec = f.samlSignIn(t, idp, "newcomer@alpha.example", "Everyone", "DLP-Admins")
	if rec.Code != http.StatusFound || sessionCookieOf(rec) == nil {
		t.Fatalf("provisioned sign-in = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if u := f.userIn(t, "newcomer@alpha.example"); u.Role != "admin" {
		t.Errorf("provisioned role = %q, want admin from the group", u.Role)
	}
	rec = f.samlSignIn(t, idp, "plain@alpha.example", "Everyone")
	if u := f.userIn(t, "plain@alpha.example"); rec.Code != http.StatusFound || u.Role != "auditor" {
		t.Errorf("no mapped group: role %q, want the default", u.Role)
	}

	// The allowed domains hold, as they do for OIDC.
	f.configureSAML(t, idp, map[string]any{"provision_users": true, "allowed_domains": []string{"alpha.example"}})
	rec = f.samlSignIn(t, idp, "someone@elsewhere.example")
	if sessionCookieOf(rec) != nil {
		t.Error("an address outside the allowed domains signed in")
	}
}

func TestIdPAssertedMFASatisfiesTheRequirementWhenAccepted(t *testing.T) {
	f, idp := samlFixture(t)
	f.configureSAML(t, idp, nil)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a",
		map[string]any{"mfa_required": "all"}); rec.Code != http.StatusOK {
		t.Fatalf("policy = %d", rec.Code)
	}

	// A password-only IdP sign-in still owes the factor.
	cookie := sessionCookieOf(f.samlSignIn(t, idp, "analyst@alpha.example"))
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil); errorCode(t, rec) != "mfa_required" {
		t.Errorf("password-only = %d", rec.Code)
	}

	// The IdP says MFA, and the workspace takes its word.
	idp.mfa = true
	cookie = sessionCookieOf(f.samlSignIn(t, idp, "analyst@alpha.example"))
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("IdP-asserted MFA = %d %s", rec.Code, rec.Body)
	}
	if mfa, _ := f.sessionInfo(t, cookie)["mfa"].(map[string]any); mfa["method"] != "idp" {
		t.Errorf("mfa = %v", mfa)
	}

	// ...unless it does not.
	f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a", map[string]any{"accept_idp_mfa": false})
	cookie = sessionCookieOf(f.samlSignIn(t, idp, "analyst@alpha.example"))
	if rec := f.idReq(t, http.MethodGet, "/api/v1/summary", cookie, nil, nil); errorCode(t, rec) != "mfa_required" {
		t.Errorf("IdP MFA not accepted = %d", rec.Code)
	}
}

func TestSAMLACSWithoutAStartedSignInIsRefused(t *testing.T) {
	f, idp := samlFixture(t)
	f.configureSAML(t, idp, nil)
	acs := consoleOrigin + "/api/v1/auth/saml/" + f.tenantA.Slug + "/acs"
	audience := consoleOrigin + "/api/v1/auth/saml/" + f.tenantA.Slug + "/metadata"
	form := url.Values{"SAMLResponse": {idp.response(t, acs, audience, "", "analyst@alpha.example")}}
	post := httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/"+f.tenantA.Slug+"/acs", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, post)
	if !strings.HasPrefix(rec.Header().Get("Location"), "/?sso_error=") || sessionCookieOf(rec) != nil {
		t.Errorf("IdP-initiated = %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

// The SAML twin of TestSSOSaveStopsWhenTheStepUpIsRefused: a refused step-up
// writes no configuration, no audit row, and only the one refusal.
func TestSAMLSaveStopsWhenTheStepUpIsRefused(t *testing.T) {
	f, idp := samlFixture(t)
	owner := f.addOwner(t)
	rec := f.idReq(t, http.MethodPut, "/api/v1/auth/saml/config", f.sessionFor(t, owner),
		map[string]any{"metadata_xml": idp.metadata(), "email_attribute": "mail"}, reason(goodReason))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("owner save without step-up = %d %s, want the step-up refusal", rec.Code, rec.Body)
	}
	oneJSONResponse(t, rec)
	if _, err := f.env.DB.SAMLConfigByTenant(t.Context(), f.tenantA.ID); !errors.Is(err, store.ErrNoSAMLConfig) {
		t.Errorf("a refused save wrote the configuration: %v", err)
	}
	if n := f.countAudit(t, "saml.configure"); n != 0 {
		t.Errorf("a refused save was audited %d times", n)
	}
	if strings.Contains(rec.Body.String(), "recovery_code") {
		t.Error("the refusal response carries a recovery code")
	}
}

// The escalation the owner-only save closes: an administrator points sign-in
// at an identity provider they control, keeps accept_idp_mfa on, and has it
// assert the owner's email with MFA. Every save path refuses them, the
// owner's configuration stays, and the swapped-in IdP gets no session.
func TestAnAdminCannotMintAnOwnerSessionThroughAnIdPSwap(t *testing.T) {
	f, idp := samlFixture(t)
	owner := f.addOwner(t)
	f.configureSAML(t, idp, nil)
	before, err := f.env.DB.SAMLConfigByTenant(t.Context(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/security/identity", "token-a",
		map[string]any{"accept_idp_mfa": true}); rec.Code != http.StatusOK {
		t.Fatalf("admin sets accept_idp_mfa = %d %s", rec.Code, rec.Body)
	}

	attacker := newSAMLIdP(t)
	attacker.mfa = true
	swap := map[string]any{
		"metadata_xml": attacker.metadata(), "email_attribute": "mail", "groups_attribute": "memberOf",
		"provision_users": true, "default_role": "admin",
	}
	oidcSwap := map[string]any{
		"issuer": "https://attacker-idp.example", "client_id": "console", "client_secret": "s3cret",
		"allowed_domains": []string{}, "provision_users": false, "default_role": "analyst",
	}
	adminCookie := f.signIn(t, "token-a")
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"SAML, admin bearer":           f.sendJSON(t, http.MethodPut, "/api/v1/auth/saml/config", "token-a", swap),
		"SAML, admin session + reason": f.idReq(t, http.MethodPut, "/api/v1/auth/saml/config", adminCookie, swap, reason(goodReason)),
		"OIDC, admin bearer":           f.sendJSON(t, http.MethodPut, "/api/v1/auth/oidc/config", "token-a", oidcSwap),
		"OIDC, admin session + reason": f.idReq(t, http.MethodPut, "/api/v1/auth/oidc/config", adminCookie, oidcSwap, reason(goodReason)),
	} {
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s = %d %s, want 403", name, rec.Code, rec.Body)
		}
	}

	after, err := f.env.DB.SAMLConfigByTenant(t.Context(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.IdPMetadata != before.IdPMetadata || after.ProvisionUsers != before.ProvisionUsers || after.DefaultRole != before.DefaultRole {
		t.Error("an admin's refused save changed the SAML configuration")
	}
	if _, err := f.env.DB.OIDCConfigByTenant(t.Context(), f.tenantA.ID); !errors.Is(err, store.ErrNoOIDCConfig) {
		t.Errorf("an admin's refused save wrote an OIDC configuration: %v", err)
	}
	if n := f.countAudit(t, "saml.configure"); n != 1 {
		t.Errorf("saml.configure rows = %d, want only the owner's", n)
	}
	if n := f.countAudit(t, "oidc.configure"); n != 0 {
		t.Errorf("oidc.configure rows = %d, want none", n)
	}

	// The attacker's IdP asserting the owner's email gets nothing.
	rec := f.samlSignIn(t, attacker, owner.Email)
	if c := sessionCookieOf(rec); c != nil || !strings.HasPrefix(rec.Header().Get("Location"), "/?sso_error=") {
		t.Errorf("the swapped-in IdP signed in as the owner: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	// The control: the owner's own IdP does sign the owner in, so the refusal
	// above is the swap failing, not SAML sign-in being broken.
	idp.mfa = true
	if c := sessionCookieOf(f.samlSignIn(t, idp, owner.Email)); c == nil {
		t.Error("the owner's own IdP did not sign the owner in")
	} else if s := f.sessionInfo(t, c); s["role"] != "owner" {
		t.Errorf("owner's SAML session = %v", s)
	}
}
