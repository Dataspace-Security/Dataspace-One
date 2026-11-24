// Package saml runs the console's SAML 2.0 sign-in, beside OIDC.
//
// The protocol work -- XML signature verification, the audience, recipient,
// destination, InResponseTo and NotBefore/NotOnOrAfter checks, decrypting
// an encrypted assertion -- is github.com/crewjam/saml's, the Go SAML
// library most deployments use, whose signature handling reads a message
// only from what its signature covers (the defence against signature
// wrapping). This package decides the policy around it:
//
//   - The workspace is decided by which configuration the sign-in was
//     started against, carried as the AuthnRequest id in a cookie and a
//     single-use ceremony row; nothing in the response can change it. An
//     IdP-initiated response, with no request of ours to answer, is refused.
//   - The assertion itself must carry a valid signature by the IdP's
//     metadata certificate. A signed Response around an unsigned assertion
//     is not enough: an assertion is what gets forwarded, cached and
//     replayed, so it is what has to be signed.
//   - Each assertion id is accepted once, recorded in the database until
//     it could no longer be accepted anyway, so a captured response is
//     refused by every replica.
//   - Email and groups come from the attributes the workspace named, and
//     an authentication context or "amr" attribute saying the IdP used a
//     second factor is reported for the workspace's MFA rule to weigh.
package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	crewsaml "github.com/crewjam/saml"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"
)

// RequestLifetime bounds how long a sign-in may take, as oidc's does.
const RequestLifetime = 10 * time.Minute

var (
	// ErrNotConfigured: the workspace has no SAML identity provider, or it
	// is switched off.
	ErrNotConfigured = errors.New("saml: workspace has no SAML identity provider")
	// ErrUnavailable: SAML needs the key encryption key (for the SP key)
	// and the console's public address (for the entity id and ACS URL).
	ErrUnavailable = errors.New("saml: needs a key encryption key and the console's public address")
	// ErrRejected covers every refusal a caller sees; the reason is logged.
	ErrRejected = errors.New("saml: sign-in rejected")
	// ErrBadMetadata is metadata that does not describe a usable IdP.
	ErrBadMetadata = errors.New("saml: the identity provider metadata is not usable")
)

// Service is SAML sign-in for every workspace on this deployment.
type Service struct {
	db      *store.DB
	sealer  pki.Sealer
	baseURL string
	now     func() time.Time
}

// New builds the service. baseURL is the console's public origin
// (-base-url); without it, or without a sealer, Ready reports false and
// every call answers ErrUnavailable.
func New(db *store.DB, sealer pki.Sealer, baseURL string, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, sealer: sealer, baseURL: strings.TrimSuffix(strings.TrimSpace(baseURL), "/"), now: now}
}

// Ready reports whether SAML can be configured and used here.
func (s *Service) Ready() bool { return s != nil && s.sealer != nil && s.baseURL != "" }

// PathPrefix is where the per-workspace endpoints live.
const PathPrefix = "/api/v1/auth/saml/"

// EntityID is this SP's entity id for a workspace: its metadata URL.
func (s *Service) EntityID(slug string) string {
	return s.baseURL + PathPrefix + url.PathEscape(slug) + "/metadata"
}

// ACSURL is where the IdP posts the response for a workspace.
func (s *Service) ACSURL(slug string) string {
	return s.baseURL + PathPrefix + url.PathEscape(slug) + "/acs"
}

// --- Configuration ------------------------------------------------------------

// ParseIdPMetadata checks metadata describes an IdP with an https
// HTTP-Redirect single sign-on endpoint (where the AuthnRequest goes) and
// at least one signing certificate. A federation aggregate is accepted;
// its first IdP is used.
func ParseIdPMetadata(raw []byte) (*crewsaml.EntityDescriptor, error) {
	ed, err := parseMetadata(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadMetadata, err)
	}
	if ed.EntityID == "" || len(ed.IDPSSODescriptors) == 0 {
		return nil, fmt.Errorf("%w: no IDPSSODescriptor", ErrBadMetadata)
	}
	idp := ed.IDPSSODescriptors[0]
	if ssoLocation(ed) == "" {
		return nil, fmt.Errorf("%w: no https HTTP-Redirect SingleSignOnService", ErrBadMetadata)
	}
	if len(signingCerts(idp.KeyDescriptors)) == 0 {
		return nil, fmt.Errorf("%w: no signing certificate", ErrBadMetadata)
	}
	return ed, nil
}

// maxMetadataDepth bounds the nesting parseMetadata will walk.
const maxMetadataDepth = 8

func parseMetadata(raw []byte) (*crewsaml.EntityDescriptor, error) {
	var ed crewsaml.EntityDescriptor
	if err := xml.Unmarshal(raw, &ed); err == nil {
		return &ed, nil
	}
	var all crewsaml.EntitiesDescriptor
	if err := xml.Unmarshal(raw, &all); err != nil {
		return nil, errors.New("not SAML metadata (no EntityDescriptor)")
	}
	if found := firstIdP(all, 0); found != nil {
		return found, nil
	}
	return nil, errors.New("no identity provider in the metadata")
}

func firstIdP(all crewsaml.EntitiesDescriptor, depth int) *crewsaml.EntityDescriptor {
	if depth > maxMetadataDepth {
		return nil
	}
	for i := range all.EntityDescriptors {
		if len(all.EntityDescriptors[i].IDPSSODescriptors) > 0 {
			return &all.EntityDescriptors[i]
		}
	}
	for _, nested := range all.EntitiesDescriptors {
		if found := firstIdP(nested, depth+1); found != nil {
			return found
		}
	}
	return nil
}

func ssoLocation(ed *crewsaml.EntityDescriptor) string {
	for _, idp := range ed.IDPSSODescriptors {
		for _, ep := range idp.SingleSignOnServices {
			if ep.Binding == crewsaml.HTTPRedirectBinding && strings.HasPrefix(ep.Location, "https://") {
				return ep.Location
			}
		}
	}
	return ""
}

func signingCerts(keys []crewsaml.KeyDescriptor) []*x509.Certificate {
	var out []*x509.Certificate
	for _, k := range keys {
		if k.Use != "" && k.Use != "signing" {
			continue
		}
		for _, c := range k.KeyInfo.X509Data.X509Certificates {
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
			if err != nil {
				continue
			}
			if cert, err := x509.ParseCertificate(der); err == nil {
				out = append(out, cert)
			}
		}
	}
	return out
}

// Summary is what the settings page shows about a configured IdP.
type Summary struct {
	EntityID      string
	SSOURL        string
	CertExpiresAt *time.Time
}

// Summarise reads the facts an administrator checks from stored metadata:
// the IdP's entity id, where sign-in goes, and when its signing
// certificate expires (the usual way SAML breaks).
func Summarise(raw string) Summary {
	ed, err := parseMetadata([]byte(raw))
	if err != nil || len(ed.IDPSSODescriptors) == 0 {
		return Summary{}
	}
	out := Summary{EntityID: ed.EntityID, SSOURL: ssoLocation(ed)}
	for _, c := range signingCerts(ed.IDPSSODescriptors[0].KeyDescriptors) {
		if out.CertExpiresAt == nil || c.NotAfter.Before(*out.CertExpiresAt) {
			t := c.NotAfter
			out.CertExpiresAt = &t
		}
	}
	return out
}

// maxMetadataBytes caps a fetched metadata document. Real ones are a few
// kilobytes; a federation aggregate is not something to load per tenant.
const maxMetadataBytes = 1 << 20

// FetchMetadata reads metadata from an https URL with the client given --
// the caller's, so the deployment's outbound address policy applies.
func FetchMetadata(ctx context.Context, client *http.Client, metadataURL string) ([]byte, error) {
	u, err := url.Parse(strings.TrimSpace(metadataURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("%w: the metadata URL must be https", ErrBadMetadata)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: could not fetch metadata: %v", ErrBadMetadata, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: metadata URL answered %s", ErrBadMetadata, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: could not read metadata: %v", ErrBadMetadata, err)
	}
	if len(body) > maxMetadataBytes {
		return nil, fmt.Errorf("%w: metadata is larger than 1 MiB", ErrBadMetadata)
	}
	return body, nil
}

// NewSPKeyPair mints the workspace's SP key and a self-signed certificate
// for its metadata: RSA-2048, ten years -- SAML SP certificates are
// trusted by pinning, not by a chain, so the expiry only has to outlive
// the configuration. The key is returned sealed.
func (s *Service) NewSPKeyPair(ctx context.Context, slug string) (sealedKey, certDER []byte, err error) {
	if !s.Ready() {
		return nil, nil, ErrUnavailable
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "DSS ONE SAML SP " + slug},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	certDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	sealedKey, err = s.sealer.Seal(ctx, x509.MarshalPKCS1PrivateKey(key))
	if err != nil {
		return nil, nil, err
	}
	return sealedKey, certDER, nil
}

// --- The service provider -------------------------------------------------------

// serviceProvider builds crewjam's SP for one workspace's configuration.
func (s *Service) serviceProvider(ctx context.Context, cfg store.SAMLConfig) (*crewsaml.ServiceProvider, error) {
	ed, err := ParseIdPMetadata([]byte(cfg.IdPMetadata))
	if err != nil {
		return nil, err
	}
	rawKey, err := s.sealer.Open(ctx, cfg.SPKey)
	if err != nil {
		return nil, fmt.Errorf("saml: open SP key: %w", err)
	}
	key, err := x509.ParsePKCS1PrivateKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("saml: parse SP key: %w", err)
	}
	cert, err := x509.ParseCertificate(cfg.SPCert)
	if err != nil {
		return nil, fmt.Errorf("saml: parse SP certificate: %w", err)
	}
	metadataURL, _ := url.Parse(s.EntityID(cfg.Slug))
	acsURL, _ := url.Parse(s.ACSURL(cfg.Slug))
	return &crewsaml.ServiceProvider{
		EntityID:                    s.EntityID(cfg.Slug),
		Key:                         key,
		Certificate:                 cert,
		MetadataURL:                 *metadataURL,
		AcsURL:                      *acsURL,
		IDPMetadata:                 ed,
		AuthnNameIDFormat:           crewsaml.UnspecifiedNameIDFormat,
		SignatureMethod:             dsig.RSASHA256SignatureMethod,
		AllowIDPInitiated:           false,
		RejectUnknownConditions:     true,
		RequireSignedResponseForCBC: true,
		MetadataValidDuration:       7 * 24 * time.Hour,
		Clock:                       dsig.NewFakeClockAt(s.now()),
	}, nil
}

// Metadata is this workspace's SP metadata, for the IdP administrator.
func (s *Service) Metadata(ctx context.Context, slug string) ([]byte, error) {
	if !s.Ready() {
		return nil, ErrUnavailable
	}
	cfg, err := s.db.SAMLConfigBySlug(ctx, slug)
	if err != nil {
		return nil, ErrNotConfigured
	}
	sp, err := s.serviceProvider(ctx, cfg)
	if err != nil {
		return nil, err
	}
	body, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), body...), nil
}

// --- Start ---------------------------------------------------------------------

// StartResult is where to send the browser, and the request id to bind
// the response to.
type StartResult struct {
	RedirectURL string
	RequestID   string
}

// Start begins a sign-in: an AuthnRequest, signed with the SP key, sent by
// redirect; its id is recorded as a single-use ceremony carrying where the
// console should land.
func (s *Service) Start(ctx context.Context, slug, redirectTo string) (StartResult, error) {
	if !s.Ready() {
		return StartResult{}, ErrUnavailable
	}
	cfg, err := s.db.SAMLConfigBySlug(ctx, slug)
	if err != nil || !cfg.Enabled {
		return StartResult{}, ErrNotConfigured
	}
	sp, err := s.serviceProvider(ctx, cfg)
	if err != nil {
		return StartResult{}, err
	}
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(crewsaml.HTTPRedirectBinding),
		crewsaml.HTTPRedirectBinding, crewsaml.HTTPPostBinding)
	if err != nil {
		return StartResult{}, fmt.Errorf("saml: build request: %w", err)
	}
	target, err := req.Redirect("", sp)
	if err != nil {
		return StartResult{}, fmt.Errorf("saml: encode request: %w", err)
	}
	if err := s.db.PutCeremony(ctx, cfg.TenantID, store.Ceremony{
		ID: req.ID, Kind: store.CeremonySAMLRequest, Data: []byte(SafeRedirect(redirectTo)),
		ExpiresAt: s.now().Add(RequestLifetime),
	}); err != nil {
		return StartResult{}, err
	}
	return StartResult{RedirectURL: target.String(), RequestID: req.ID}, nil
}

// --- Complete --------------------------------------------------------------------

// Identity is a verified SAML sign-in.
type Identity struct {
	TenantID   uuid.UUID
	Email      string
	Name       string
	Groups     []string
	MFA        bool
	RedirectTo string
}

// replayCache is crewjam's AssertionReplayCache over the database, for one
// workspace and one request's context.
type replayCache struct {
	ctx      context.Context
	db       *store.DB
	tenantID uuid.UUID
}

func (c replayCache) Consume(assertionID string, expiresAt time.Time) error {
	err := c.db.ConsumeSAMLAssertion(c.ctx, c.tenantID, assertionID, expiresAt)
	if errors.Is(err, store.ErrAssertionReplayed) {
		return crewsaml.ErrAssertionReplayed
	}
	return err
}

// signedElements is the signature verifier crewjam calls for each signed
// element it accepts. It verifies exactly as the library would (goxmldsig,
// against the IdP's metadata certificates) and records which elements
// carried a valid signature, so Complete can insist the assertion was one.
type signedElements struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (v *signedElements) VerifySignature(vc *dsig.ValidationContext, el *etree.Element) error {
	_, err := v.VerifySignedElement(vc, el)
	return err
}

func (v *signedElements) VerifySignedElement(vc *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	signed, err := vc.Validate(el)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.seen[el.Tag+"#"+el.SelectAttrValue("ID", "")] = true
	v.mu.Unlock()
	return signed, nil
}

// Complete verifies the response the IdP posted to a workspace's ACS URL.
// requestID is the AuthnRequest id from the browser's cookie; the ceremony
// row for it is consumed whatever happens next.
func (s *Service) Complete(ctx context.Context, slug, requestID, samlResponse string) (Identity, error) {
	if !s.Ready() {
		return Identity{}, ErrUnavailable
	}
	cfg, err := s.db.SAMLConfigBySlug(ctx, slug)
	if err != nil || !cfg.Enabled {
		return Identity{}, ErrNotConfigured
	}
	if requestID == "" {
		return Identity{}, fmt.Errorf("%w: no sign-in in progress (IdP-initiated sign-in is not accepted)", ErrRejected)
	}
	ceremony, err := s.db.TakeCeremony(ctx, cfg.TenantID, requestID, store.CeremonySAMLRequest, uuid.Nil, s.now())
	if err != nil {
		return Identity{}, fmt.Errorf("%w: unknown or expired request", ErrRejected)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(samlResponse))
	if err != nil || len(raw) == 0 {
		return Identity{}, fmt.Errorf("%w: SAMLResponse is not base64", ErrRejected)
	}

	sp, err := s.serviceProvider(ctx, cfg)
	if err != nil {
		return Identity{}, err
	}
	verifier := &signedElements{seen: map[string]bool{}}
	sp.SignatureVerifier = verifier
	sp.ReplayCache = replayCache{ctx: ctx, db: s.db, tenantID: cfg.TenantID}

	assertion, err := sp.ParseXMLResponse(raw, []string{requestID}, sp.AcsURL)
	if err != nil {
		var detail *crewsaml.InvalidResponseError
		if errors.As(err, &detail) {
			err = detail.PrivateErr
		}
		return Identity{}, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	if !verifier.seen["Assertion#"+assertion.ID] {
		return Identity{}, fmt.Errorf("%w: the assertion is not signed (signed assertions are required)", ErrRejected)
	}

	id := Identity{TenantID: cfg.TenantID, RedirectTo: SafeRedirect(string(ceremony.Data))}
	id.Email = strings.ToLower(strings.TrimSpace(attribute(assertion, cfg.EmailAttribute,
		"email", "mail", "emailaddress", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		"urn:oid:0.9.2342.19200300.100.1.3")))
	if id.Email == "" && assertion.Subject != nil && assertion.Subject.NameID != nil &&
		strings.Contains(assertion.Subject.NameID.Value, "@") {
		id.Email = strings.ToLower(strings.TrimSpace(assertion.Subject.NameID.Value))
	}
	if id.Email == "" || !strings.Contains(id.Email, "@") {
		return Identity{}, fmt.Errorf("%w: the assertion carries no email address", ErrRejected)
	}
	if !cfg.DomainAllowed(id.Email) {
		return Identity{}, fmt.Errorf("%w: %s is not in an allowed domain", ErrRejected, id.Email)
	}
	id.Name = attribute(assertion, "", "displayName", "name",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "urn:oid:2.16.840.1.113730.3.1.241")
	if cfg.GroupsAttribute != "" {
		id.Groups = attributeValues(assertion, cfg.GroupsAttribute)
	}
	id.MFA = assertedMFA(assertion)
	return id, nil
}

// attribute returns the first value of the first named attribute present,
// matched on Name or FriendlyName, case-insensitively. The configured name
// is tried first; the common spellings follow.
func attribute(a *crewsaml.Assertion, configured string, fallbacks ...string) string {
	names := fallbacks
	if configured != "" {
		names = []string{configured}
	}
	for _, name := range names {
		if v := attributeValues(a, name); len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func attributeValues(a *crewsaml.Assertion, name string) []string {
	var out []string
	for _, st := range a.AttributeStatements {
		for _, attr := range st.Attributes {
			if !strings.EqualFold(attr.Name, name) && !strings.EqualFold(attr.FriendlyName, name) {
				continue
			}
			for _, v := range attr.Values {
				if s := strings.TrimSpace(v.Value); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// mfaContexts are authentication context classes that mean "more than a
// password": the SAML 2.0 classes for smart cards, hardware tokens and
// multi-factor, and the values Entra ID, Okta and ADFS use for MFA.
var mfaContexts = map[string]bool{
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor":                 true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract":     true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered": true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard":                   true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI":                true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken":               true,
	"http://schemas.microsoft.com/claims/multipleauthn":                  true,
	"http://schemas.microsoft.com/ws/2012/12/authmethod/phonefactor":     true,
	"urn:okta:saml:2.0:ac:classes:mfa":                                   true,
}

// assertedMFA reports whether the IdP says the person used a second factor:
// an MFA authentication context class, or an "amr" /
// authnmethodsreferences attribute naming one.
func assertedMFA(a *crewsaml.Assertion) bool {
	for _, st := range a.AuthnStatements {
		if ref := st.AuthnContext.AuthnContextClassRef; ref != nil && mfaContexts[strings.TrimSpace(ref.Value)] {
			return true
		}
	}
	for _, name := range []string{"amr", "http://schemas.microsoft.com/claims/authnmethodsreferences"} {
		for _, v := range attributeValues(a, name) {
			if MFAMethodReference(v) {
				return true
			}
		}
	}
	return false
}

// MFAMethodReference reports whether one "amr" value (RFC 8176) or its
// SAML/Entra spelling names a second factor. Shared with OIDC.
func MFAMethodReference(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "mfa", "otp", "hwk", "swk", "sc", "fido", "multipleauthn", "u2f", "webauthn",
		"http://schemas.microsoft.com/claims/multipleauthn":
		return true
	}
	return false
}

// SafeRedirect keeps the post-sign-in landing spot inside this origin, the
// same rule the OIDC flow applies: a path, never a host.
func SafeRedirect(target string) string {
	target = strings.TrimSpace(target)
	if target == "" || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") ||
		strings.HasPrefix(target, "/\\") || strings.ContainsAny(target, "\r\n") {
		return "/"
	}
	if u, err := url.Parse(target); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return target
}

// GroupRole is the highest-privilege role any of the person's groups maps
// to, for an account created on first sign-in; "" when none does.
func GroupRole(groups []string, mapping map[string]string) string {
	rank := map[string]int{"auditor": 1, "analyst": 2, "admin": 3, "owner": 4}
	best := ""
	for _, g := range groups {
		for name, role := range mapping {
			if strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(g)) && rank[role] > rank[best] {
				best = role
			}
		}
	}
	return best
}
