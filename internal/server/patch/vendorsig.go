package patch

// Vendor-signature verification at intake.
//
// A bundle's manifest carries a vendor_signature the bundle author claims. It
// is NEVER trusted: intake re-checks every extracted payload here and the
// result overwrites the claim before the package is recorded, so the approval
// UI shows the signer this server verified.
//
// What each payload kind gets:
//
//	.exe .dll .sys        Authenticode, fully verified in pure Go
//	                      (internal/patch/acquire/authenticode): image digest,
//	                      signer signature, chain to a trusted code-signing
//	                      root at the timestamp. valid | invalid | unsigned.
//	.msix .appx (bundles) STRUCTURAL check only: AppxSignature.p7x present and
//	                      its signer certificate's subject equals the
//	                      Identity Publisher in the package manifest. No
//	                      in-tree MSIX verifier exists (block map hashes and
//	                      the p7x signature are not checked), so a pass is
//	                      reported "unverified", never "valid".
//	.msi                  unverified: the MSI DigitalSignature stream is not
//	                      verified in-tree. The Property table is read
//	                      (internal/patch/msi) for the detail shown to the
//	                      approver.
//	anything else         unverified (msu, cab, zip archives, pkg, deb, rpm,
//	                      agent packages), with the reason.
//
// Authenticode leaf certificates are checked against their CRL at intake;
// when the CRL cannot be fetched the payload is reported unverified, not valid.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
	"github.com/dataspace-security/dssone/internal/patch/acquire/authenticode"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/msi"
)

// Vendor signature statuses recorded on a package.
const (
	VendorValid      = "valid"
	VendorInvalid    = "invalid"
	VendorUnsigned   = "unsigned"
	VendorUnverified = "unverified"
)

// intakeCRLTimeout bounds one CRL fetch during bundle intake.
const intakeCRLTimeout = 5 * time.Second

// VendorChecker verifies vendor signatures of extracted payloads.
type VendorChecker struct {
	// Roots are the code-signing trust anchors; nil means
	// authenticode.DefaultRoots() (the host's system roots).
	Roots *x509.CertPool
	// RequireValid rejects a bundle in which any payload is invalid or
	// unsigned. unverified (no in-tree verifier for the format) still passes.
	RequireValid bool
	// CheckRevocation enables CRL checking at intake using Revocation (or a
	// default RevocationChecker if nil).
	CheckRevocation bool
	Revocation      *acquire.RevocationChecker
	// PinnedThumbprints optionally pins expected MSIX signer thumbprints when
	// PowerShell Get-AuthenticodeSignature runs on Windows hosts.
	PinnedThumbprints []string
	// Now is the verification time when a signature has no timestamp.
	Now func() time.Time
}

// Check verifies the payload at path of the given package kind.
func (c VendorChecker) Check(path, kind string) manifest.VendorSignature {
	vs, _ := c.check(path, manifest.Package{Kind: kind})
	return vs
}

// Rejects reports whether a status makes the bundle fail under RequireValid.
func (c VendorChecker) Rejects(status string) bool {
	return c.RequireValid && (status == VendorInvalid || status == VendorUnsigned)
}

func (c VendorChecker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// check returns the verified signature and a human-readable reason.
func (c VendorChecker) check(path string, p manifest.Package) (manifest.VendorSignature, string) {
	at := c.now().UTC()
	vs := func(status, signer string) manifest.VendorSignature {
		return manifest.VendorSignature{Status: status, Signer: signer, CheckedAt: at.Format(time.RFC3339)}
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".exe", ".dll", ".sys":
		roots := c.Roots
		if roots == nil {
			r, err := authenticode.DefaultRoots()
			if err != nil {
				return vs(VendorUnverified, ""), "Authenticode not checked: " + err.Error()
			}
			roots = r
		}
		res, err := authenticode.VerifyFile(path, authenticode.Options{Roots: roots, Now: at})
		switch {
		case errors.Is(err, authenticode.ErrNotSigned):
			return vs(VendorUnsigned, ""), "no Authenticode signature"
		case err != nil:
			return vs(VendorInvalid, ""), "Authenticode: " + err.Error()
		}
		if (c.CheckRevocation || c.Revocation != nil) && res.Leaf != nil {
			rc := c.Revocation
			if rc == nil {
				// G8: a short bound so an unreachable CRL does not hold intake
				// for 30 s per payload.
				rc = &acquire.RevocationChecker{Timeout: intakeCRLTimeout}
			}
			rev := rc.Check(context.Background(), res.Leaf, res.IssuerCert, res.SignedAt)
			switch rev.Status {
			case acquire.RevocationRevoked:
				return vs(VendorInvalid, res.Signer), "Authenticode certificate revoked: " + rev.Detail
			case acquire.RevocationGood:
			default:
				// G8: an unreachable CRL is not proof of good standing. Report
				// the signature as unverified so the approver sees it, instead
				// of a "valid" that silently skipped revocation.
				return vs(VendorUnverified, res.Signer), fmt.Sprintf(
					"Authenticode signature valid, signer %q issued by %q, but revocation could not be checked: %s",
					res.Signer, res.Issuer, rev.Detail)
			}
		}
		return vs(VendorValid, res.Signer), fmt.Sprintf("Authenticode valid, signer %q issued by %q", res.Signer, res.Issuer)
	case ".msix", ".appx", ".msixbundle", ".appxbundle":
		return c.checkMsix(path, p, vs)
	case ".msi":
		detail := "MSI signature (DigitalSignature stream) is not verified in-tree"
		if in, err := msi.ReadInfo(path); err != nil {
			detail += "; MSI properties unreadable: " + err.Error()
		} else {
			detail += fmt.Sprintf("; Manufacturer %q, ProductCode %s", in.Manufacturer, in.ProductCode)
		}
		return vs(VendorUnverified, ""), detail
	case ".zip":
		return vs(VendorUnverified, ""), "archive payload: the installer inside is not verified at intake"
	case ".pkg", ".mpkg", ".dmg":
		if hr := acquire.VerifyMacOSPackage(context.Background(), path); hr.Supported {
			if hr.Valid {
				return vs(VendorValid, hr.Signer), hr.Detail
			}
			return vs(VendorInvalid, hr.Signer), hr.Detail
		}
		return vs(VendorUnverified, ""), "macOS Developer ID & notarization check requires a darwin host"
	}
	if ext == "" {
		ext = "(no extension)"
	}
	return vs(VendorUnverified, ""), "no in-tree vendor-signature verifier for " + ext
}

// maxAppxManifest bounds how much of a package manifest is read.
const maxAppxManifest = 4 << 20

func (c VendorChecker) checkMsix(path string, p manifest.Package, vs func(string, string) manifest.VendorSignature) (manifest.VendorSignature, string) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return vs(VendorInvalid, ""), "MSIX: not a readable package: " + err.Error()
	}
	defer zr.Close()
	var sigFile, manFile *zip.File
	for _, f := range zr.File {
		switch strings.ToLower(f.Name) {
		case "appxsignature.p7x":
			sigFile = f
		case "appxmanifest.xml", "appxmetadata/appxbundlemanifest.xml":
			manFile = f
		}
	}
	if sigFile == nil {
		return vs(VendorUnsigned, ""), "MSIX: no AppxSignature.p7x"
	}
	if manFile == nil {
		return vs(VendorInvalid, ""), "MSIX: no AppxManifest.xml or AppxBundleManifest.xml"
	}
	publisher, err := readPublisher(manFile)
	if err != nil {
		return vs(VendorInvalid, ""), "MSIX: " + err.Error()
	}
	if p.Msix != nil && p.Msix.Publisher != "" && !samePublisher(p.Msix.Publisher, publisher) {
		return vs(VendorInvalid, ""), fmt.Sprintf("MSIX: manifest says publisher %q, the package says %q", p.Msix.Publisher, publisher)
	}
	raw, err := readZipFile(sigFile, maxAppxManifest)
	if err != nil {
		return vs(VendorInvalid, ""), "MSIX: AppxSignature.p7x: " + err.Error()
	}
	// AppxSignature.p7x is the "PKCX" magic followed by a DER PKCS#7.
	der, ok := bytes.CutPrefix(raw, []byte("PKCX"))
	if !ok {
		return vs(VendorInvalid, ""), "MSIX: AppxSignature.p7x has no PKCX header"
	}
	signer, _, err := authenticode.PKCS7Signer(der)
	if err != nil {
		return vs(VendorInvalid, ""), "MSIX: AppxSignature.p7x: " + err.Error()
	}
	if !samePublisher(publisher, subjectDN(signer.Subject)) {
		return vs(VendorInvalid, ""), fmt.Sprintf("MSIX: signer %q does not match publisher %q", subjectDN(signer.Subject), publisher)
	}
	if hr := acquire.VerifyMSIXSignature(context.Background(), path, c.PinnedThumbprints); hr.Supported {
		if hr.Valid {
			return vs(VendorValid, signer.Subject.CommonName), hr.Detail
		}
		return vs(VendorInvalid, signer.Subject.CommonName), hr.Detail
	}
	return vs(VendorUnverified, signer.Subject.CommonName),
		fmt.Sprintf("MSIX structural check only (signature and block map NOT verified): signer %q matches publisher", signer.Subject.CommonName)
}

func readZipFile(f *zip.File, max int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, nil
}

// readPublisher returns the Publisher attribute of the first Identity
// element of an AppxManifest.xml or AppxBundleManifest.xml.
func readPublisher(f *zip.File) (string, error) {
	b, err := readZipFile(f, maxAppxManifest)
	if err != nil {
		return "", fmt.Errorf("%s: %w", f.Name, err)
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return "", fmt.Errorf("%s: no Identity element", f.Name)
		}
		if err != nil {
			return "", fmt.Errorf("%s: %w", f.Name, err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "Identity" {
			for _, a := range se.Attr {
				if a.Name.Local == "Publisher" && strings.TrimSpace(a.Value) != "" {
					return strings.TrimSpace(a.Value), nil
				}
			}
			return "", fmt.Errorf("%s: Identity has no Publisher", f.Name)
		}
	}
}

// dnNames maps the subject attribute OIDs to the short names Windows uses in
// an MSIX Publisher string; anything else is written OID.<dotted>.
var dnNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.7": "L", "2.5.4.8": "S",
	"2.5.4.6": "C", "2.5.4.9": "STREET", "2.5.4.5": "SERIALNUMBER", "2.5.4.17": "POSTALCODE",
	"1.2.840.113549.1.9.1": "E", "0.9.2342.19200300.100.1.25": "DC",
}

// subjectDN renders a certificate subject as a Windows-style DN.
func subjectDN(n pkix.Name) string {
	parts := make([]string, 0, len(n.Names))
	for _, a := range n.Names {
		t, ok := dnNames[a.Type.String()]
		if !ok {
			t = "OID." + a.Type.String()
		}
		parts = append(parts, t+"="+fmt.Sprint(a.Value))
	}
	return strings.Join(parts, ", ")
}

// samePublisher compares two DNs as sets of TYPE=value pairs: attribute
// order, spacing around separators, quoting, ST vs S and the case of the type
// names do not matter; values compare exactly.
func samePublisher(a, b string) bool {
	x, y := dnPairs(a), dnPairs(b)
	if len(x) == 0 || len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func dnPairs(dn string) []string {
	var parts []string
	var cur strings.Builder
	quoted, escaped := false, false
	for _, r := range dn {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case (r == ',' || r == ';' || r == '+') && !quoted:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, cur.String())
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		if k == "ST" {
			k = "S"
		}
		out = append(out, k+"="+strings.TrimSpace(v))
	}
	sort.Strings(out)
	return out
}
