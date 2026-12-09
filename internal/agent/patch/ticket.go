package agent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// This file is the fail-safe gate of the patch path. A server-signed ticket
// travels with every assignment; nothing is installed unless Trust.VerifyTicket
// accepts it. It is deliberately independent of the DLP policy cache's key: the
// ticket is verified under the patch signing keys pinned at enrollment.
//
// Verification fails CLOSED and in a fixed order, so the reported reason is the
// first thing that was wrong:
//
//  1. a pinned key exists at all
//  2. the signature verifies under a pinned key
//  3. the bytes decode strictly
//  4. the ticket names THIS tenant and device
//  5. the ticket is inside its validity window
//  6. the embedded package matches the signed sha256/size/id
//  7. somebody approved it
//  8. the tenant is entitled to patch this OS family

// Typed failures. Every one wraps ErrUnverifiedPatch, so a caller that only
// cares "did verification fail" tests one sentinel, and one that wants the
// reason tests the specific one.
var (
	ErrNoPinnedKey   = fmt.Errorf("%w: no pinned patch key, re-enroll this device", ErrUnverifiedPatch)
	ErrBadSignature  = fmt.Errorf("%w: ticket signature does not verify under a pinned key", ErrUnverifiedPatch)
	ErrMalformed     = fmt.Errorf("%w: ticket is malformed", ErrUnverifiedPatch)
	ErrWrongDevice   = fmt.Errorf("%w: ticket is not for this tenant/device", ErrUnverifiedPatch)
	ErrTicketExpired = fmt.Errorf("%w: ticket is outside its validity window", ErrUnverifiedPatch)
	ErrHashBinding   = fmt.Errorf("%w: embedded package does not match the signed hash/size/id", ErrUnverifiedPatch)
	ErrNotApproved   = fmt.Errorf("%w: ticket carries no approval", ErrUnverifiedPatch)
	ErrNotEntitled   = fmt.Errorf("%w: tenant is not entitled to this patch capability", ErrUnverifiedPatch)
)

// ticketSkew is how far in the future a ticket's IssuedAt may be before the
// agent distrusts it (clock drift between server and endpoint).
const ticketSkew = 5 * time.Minute

// FeatureGate reports whether a paid add-on capability is effective for this
// device. The policy cache implements it and fails closed.
type FeatureGate interface {
	FeatureOn(product, feature string) bool
}

// Trust is everything the agent needs to judge a ticket. Built once from the
// enrollment identity.
type Trust struct {
	// Keys are the patch signing public keys pinned at enrollment.
	Keys []ed25519.PublicKey
	// Ring, when non-nil, is the live key set and takes precedence over Keys.
	// It is a pointer so every copy of this Trust sees a key rotation.
	Ring *KeyRing
	// Features gates the entitlement check. Nil denies everything.
	Features FeatureGate
	// TenantID and DeviceID are this device's own identity; a ticket for any
	// other pair is refused.
	TenantID string
	DeviceID string
	// Now overrides the clock (tests). Defaults to time.Now.
	Now func() time.Time
}

// patcherProduct and the feature names mirror internal/server/billing (product
// "patcher": free "windows", paid "multi_os"). They are string literals because
// the agent must not import internal/server/*.
const (
	patcherProduct      = "patcher"
	featureWindows      = "windows"
	featureMultiOS      = "multi_os"
	ticketEntitlementOS = "windows"
)

// featureForOS maps a package's target OS onto the billing feature that
// entitles patching it.
func featureForOS(os string) string {
	if strings.EqualFold(strings.TrimSpace(os), ticketEntitlementOS) {
		return featureWindows
	}
	return featureMultiOS
}

// VerifyTicket checks a signed ticket and, only if every check passes, returns
// the decoded ticket and the package the server approved. On any failure it
// returns a zero value and an error wrapping ErrUnverifiedPatch; the caller
// must install nothing.
func (t Trust) VerifyTicket(s protocol.SignedPatchTicket) (protocol.PatchTicket, manifest.Package, error) {
	var zeroT protocol.PatchTicket
	var zeroP manifest.Package

	// 1. A pinned key must exist.
	keys := t.keyList()
	if len(keys) == 0 {
		return zeroT, zeroP, ErrNoPinnedKey
	}

	// 2. Signature, over the exact bytes, under a pinned key whose id matches.
	// ed25519.Verify panics on a wrong-length key, so a malformed pin is
	// skipped, never passed through.
	if len(s.Ticket) == 0 || len(s.Signature) != ed25519.SignatureSize {
		return zeroT, zeroP, ErrBadSignature
	}
	verified := false
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			continue
		}
		if s.KeyID != "" && manifest.KeyID(k) != s.KeyID {
			continue
		}
		if ed25519.Verify(k, s.Ticket, s.Signature) {
			verified = true
			break
		}
	}
	if !verified {
		return zeroT, zeroP, ErrBadSignature
	}

	// 3. Decode of the signed bytes. Unknown fields are ignored so an agent
	// keeps accepting a ticket after the server adds one. The signature is
	// over the exact bytes, so ignoring a field does not widen what was signed.
	var tk protocol.PatchTicket
	dec := json.NewDecoder(bytes.NewReader(s.Ticket))
	if err := dec.Decode(&tk); err != nil {
		return zeroT, zeroP, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return zeroT, zeroP, fmt.Errorf("%w: trailing data after ticket", ErrMalformed)
	}
	if tk.V != protocol.PatchTicketVersion {
		return zeroT, zeroP, fmt.Errorf("%w: unsupported version %d", ErrMalformed, tk.V)
	}
	if tk.Operation != protocol.PatchOpInstall && tk.Operation != protocol.PatchOpRollback && tk.Operation != protocol.PatchOpRepair {
		return zeroT, zeroP, fmt.Errorf("%w: unknown operation %q", ErrMalformed, tk.Operation)
	}
	if s.KeyID != "" && tk.KeyID != s.KeyID {
		return zeroT, zeroP, fmt.Errorf("%w: envelope key id differs from the signed key id", ErrBadSignature)
	}

	// 4. Bound to this tenant and device. Empty on either side never matches.
	if t.TenantID == "" || t.DeviceID == "" || tk.TenantID != t.TenantID || tk.DeviceID != t.DeviceID {
		return zeroT, zeroP, ErrWrongDevice
	}

	// 5. Validity window. IssuedAt may lead our clock by a few minutes.
	now := time.Now()
	if t.Now != nil {
		now = t.Now()
	}
	if now.Before(tk.IssuedAt.Add(-ticketSkew)) || now.After(tk.NotAfter) {
		return zeroT, zeroP, ErrTicketExpired
	}

	// 6. The embedded package is what was signed: same id, hash and size.
	var pkg manifest.Package
	if err := json.Unmarshal(tk.Package, &pkg); err != nil {
		return zeroT, zeroP, fmt.Errorf("%w: embedded package: %v", ErrHashBinding, err)
	}
	if pkg.Kind == manifest.KindNative {
		// A native-source package has no payload: what is bound is the
		// source, name and pinned version inside the signed package, and
		// they must be well formed. A ticket that names a hash, or a
		// package with a file, is not a native install.
		if tk.SHA256 != "" || tk.Size != 0 || pkg.File != (manifest.FileRef{}) ||
			pkg.PackageID != tk.PackageID || tk.PackageID == "" || manifest.ValidateNative(pkg) != nil {
			return zeroT, zeroP, ErrHashBinding
		}
	} else if tk.SHA256 == "" || tk.Size <= 0 ||
		pkg.File.SHA256 != tk.SHA256 || pkg.File.Size != tk.Size || pkg.PackageID != tk.PackageID || tk.PackageID == "" {
		return zeroT, zeroP, ErrHashBinding
	}

	// 7. Approval evidence.
	if len(tk.ApprovalRefs) == 0 {
		return zeroT, zeroP, ErrNotApproved
	}

	// 8. Entitlement, fail-closed through the verified policy bundle.
	if t.Features == nil || !t.Features.FeatureOn(patcherProduct, featureForOS(pkg.Applicability.OS)) {
		return zeroT, zeroP, ErrNotEntitled
	}

	return tk, pkg, nil
}
