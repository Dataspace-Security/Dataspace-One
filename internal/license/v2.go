package license

// License v2 (dslic2): the offline licence that carries per-product grants.
//
// # Why a second format rather than a field on the first
//
// The package comment on license.go is explicit: every field a licence carries
// is a restriction the binary must understand to honour, so a new *restriction*
// class never arrives as an extra field on dslic1 -- an older binary would read
// it and silently under-enforce. It arrives as a new token prefix with its own
// signing context, so a build too old to understand per-product grants refuses a
// dslic2 token outright (dslic1 Parse routes any dslic* prefix it does not know
// to ErrWrongVersion) rather than ignoring the grants it cannot see.
//
// dslic1 Sign/Parse are left byte-for-byte unchanged. dslic2 mirrors their
// sign/verify discipline exactly -- base64 of the signed payload, a
// domain-separated signing context, Validate at both sign and parse time,
// whitespace stripping on the way in, the same MaxTokenSize bound and the same
// error sentinels -- differing only in the prefix and the context.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// PrefixV2 identifies the v2 token format. A new restriction class (per-product
// grants) gets a new prefix so an older binary refuses it rather than
// under-enforce. See the package comment on license.go.
const PrefixV2 = "dslic2"

// signingContextV2 is prepended to the payload before signing. It is distinct
// from the v1 context so that a v1 signature can never be replayed as a v2
// licence or vice versa.
const signingContextV2 = "dataspace-dlp:license:v2:"

// Product is what a grant applies to. The two products this deployment sells
// entitlements for are the DLP control plane and the absorbed offline patcher.
const (
	ProductDLP     = "dlp"
	ProductPatcher = "patcher"
	// ProductVulnerability is vulnerability management as its own product
	// line (PRD 47): CVE exposure, risk ranking, SLAs and exceptions. Sold
	// with the patcher as the Patch & Vulnerability edition, or in Unified.
	ProductVulnerability = "vulnerability"
)

// Editions (PRD 47): the SKUs a licence or a subscription is sold as. An
// edition names the products it includes; the grants still carry the seats
// and features, so an edition is a label the console and the invoice show,
// checked against the grants rather than trusted instead of them.
const (
	EditionDLP                = "dlp"
	EditionPatchVulnerability = "patch_vulnerability"
	EditionUnified            = "unified"
)

// EditionProducts is the products each edition must carry a grant for.
var EditionProducts = map[string][]string{
	EditionDLP:                {ProductDLP},
	EditionPatchVulnerability: {ProductPatcher, ProductVulnerability},
	EditionUnified:            {ProductDLP, ProductPatcher, ProductVulnerability},
}

func validProduct(p string) bool {
	return p == ProductDLP || p == ProductPatcher || p == ProductVulnerability
}

// Grant is one product's worth of entitlement inside a v2 licence: which paid
// features that product is allowed, how many seats, and the optional per-feature
// price list, bounded by the same term as the licence.
type Grant struct {
	// Product is which product this grant entitles: dlp or patcher.
	Product string `json:"product"`

	// PaidFeatures are the gated features this grant unlocks. Non-nil even when
	// empty, so a grant that pays for no paid feature is "{}" rather than null.
	PaidFeatures []string `json:"paid_features"`

	// Seats is the seat ceiling for this product, by the product's own seat
	// definition. At least one.
	Seats int `json:"seats"`

	// Prices is an optional per-feature price list, in paise, for an on-prem
	// deployment that has no billing provider to quote from. Omitted when empty.
	Prices map[string]int64 `json:"prices,omitempty"`

	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
}

// LicenseV2 is the v2 licence document: the same identity and term fields as a
// v1 licence, carrying one or more per-product grants instead of a single seat
// count.
type LicenseV2 struct {
	ID         string    `json:"id"`
	Customer   string    `json:"customer"`
	Deployment string    `json:"deployment,omitempty"`
	IssuedAt   time.Time `json:"issued_at"`
	Grants     []Grant   `json:"grants"`
	Note       string    `json:"note,omitempty"`
	// Edition is the SKU this licence was sold as (EditionDLP,
	// EditionPatchVulnerability, EditionUnified). Optional: a licence issued
	// before editions existed has none, and is read from its grants alone.
	Edition string `json:"edition,omitempty"`
}

// Validate checks the v2 document is internally coherent. Like v1's Validate it
// runs at issue time so an unusable licence is never posted, and again at parse
// time so a signed-but-nonsensical document is rejected rather than interpreted.
func (l LicenseV2) Validate() error {
	switch {
	case strings.TrimSpace(l.ID) == "":
		return errors.New("license: id is required")
	case strings.TrimSpace(l.Customer) == "":
		return errors.New("license: customer is required")
	case len(l.Grants) == 0:
		return errors.New("license: at least one grant is required")
	}
	for i, g := range l.Grants {
		switch {
		case !validProduct(g.Product):
			return fmt.Errorf("license: grant %d: product must be %q, %q or %q", i, ProductDLP, ProductPatcher, ProductVulnerability)
		case g.Seats < 1:
			return fmt.Errorf("license: grant %d: seats must be at least 1", i)
		case g.NotBefore.IsZero() || g.ExpiresAt.IsZero():
			return fmt.Errorf("license: grant %d: not_before and expires_at are required", i)
		case !g.ExpiresAt.After(g.NotBefore):
			return fmt.Errorf("license: grant %d: expires_at must be after not_before", i)
		case g.PaidFeatures == nil:
			return fmt.Errorf("license: grant %d: paid_features must not be null", i)
		}
	}
	if l.Edition != "" {
		need, ok := EditionProducts[l.Edition]
		if !ok {
			return fmt.Errorf("license: edition %q is not one of dlp, patch_vulnerability, unified", l.Edition)
		}
		have := map[string]bool{}
		for _, g := range l.Grants {
			have[g.Product] = true
		}
		for _, p := range need {
			if !have[p] {
				return fmt.Errorf("license: edition %q needs a %q grant", l.Edition, p)
			}
		}
	}
	return nil
}

// SignV2 produces a v2 licence token. Vendor-side: the private key never leaves
// the issuing machine and is not in this repository. It mirrors Sign exactly,
// differing only in the prefix and the signing context.
func SignV2(priv ed25519.PrivateKey, l LicenseV2) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("license: bad private key")
	}
	if err := l.Validate(); err != nil {
		return "", err
	}
	payload, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("license: encode: %w", err)
	}
	sig := ed25519.Sign(priv, signedBytesV2(payload))
	return PrefixV2 + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParseV2 verifies a v2 token and returns what it says. It mirrors Parse
// exactly -- the payload is verified as the exact bytes the issuer signed, with
// no re-serialisation-and-compare -- differing only in the prefix and context.
func ParseV2(pub ed25519.PublicKey, token string) (LicenseV2, error) {
	if len(pub) != ed25519.PublicKeySize {
		return LicenseV2{}, ErrNoPublicKey
	}
	if len(token) > MaxTokenSize {
		return LicenseV2{}, fmt.Errorf("%w: longer than %d bytes", ErrMalformed, MaxTokenSize)
	}

	// A licence reaches an operator by email and arrives wrapped, indented, or
	// with a stray newline from the paste. None of that changes what was signed.
	token = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, token)

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return LicenseV2{}, ErrMalformed
	}
	if parts[0] != PrefixV2 {
		// Told apart from ordinary junk: a token for a format this build does
		// not understand is a version problem, not a corrupt file.
		if strings.HasPrefix(parts[0], "dslic") {
			return LicenseV2{}, fmt.Errorf("%w: %s", ErrWrongVersion, parts[0])
		}
		return LicenseV2{}, ErrMalformed
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return LicenseV2{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return LicenseV2{}, ErrMalformed
	}
	if !ed25519.Verify(pub, signedBytesV2(payload), sig) {
		return LicenseV2{}, ErrBadSignature
	}

	var l LicenseV2
	if err := json.Unmarshal(payload, &l); err != nil {
		return LicenseV2{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	// A signed document is not automatically a sensible one, exactly as in v1.
	if err := l.Validate(); err != nil {
		return LicenseV2{}, err
	}
	return l, nil
}

func signedBytesV2(payload []byte) []byte {
	b := make([]byte, 0, len(signingContextV2)+len(payload))
	b = append(b, signingContextV2...)
	return append(b, payload...)
}

// ToDLPGrant maps a dslic1 licence to a single DLP Grant, so the on-prem path
// has a v2-shaped entitlement to feed the billing source selector (FEAT-002)
// without re-issuing every private-edition customer a new licence.
//
// The paid features granted are the five the historical private/paid edition
// has always included -- ai_prompt, edm, siem, ticketing, sso -- which are
// exactly what billing.Allows unlocks for the team and enterprise plans, so no
// on-prem customer loses a feature in the move to v2-shaped entitlements.
// discovery and long_retention were not separately sold under dslic1, so they
// are deliberately not granted here, matching the SaaS data-migration decision
// in FEAT-001 (the plan->features case that maps team/enterprise/trial to those
// same five features and nothing more).
func (l License) ToDLPGrant() Grant {
	return Grant{
		Product:      ProductDLP,
		PaidFeatures: []string{"ai_prompt", "edm", "siem", "ticketing", "sso"},
		Seats:        l.MaxDevices,
		NotBefore:    l.NotBefore,
		ExpiresAt:    l.ExpiresAt,
	}
}

// AllowedFeatures is the set of paid features this grant unlocks, returned as
// held -- the slice is the authority a caller reads an entitlement decision
// from on-prem, where there is no live catalogue. Nil-safe by construction: a
// zero Grant carries a nil PaidFeatures and that is returned unchanged, so the
// caller sees "no paid feature" rather than a panic.
func (g Grant) AllowedFeatures() []string {
	return g.PaidFeatures
}
