package patch

import (
	"archive/zip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// No database: the vendor checker is a pure function of the payload file.

// minimalPE is a PE32+ image with no sections and no certificate table.
func minimalPE(body []byte) []byte {
	b := make([]byte, 0x40+24+240)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x44:], 0x8664)
	binary.LittleEndian.PutUint16(b[0x40+20:], 240)
	opt := 0x40 + 24
	binary.LittleEndian.PutUint16(b[opt:], 0x20b)
	binary.LittleEndian.PutUint32(b[opt+108:], 16) // NumberOfRvaAndSizes
	b = append(b, body...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

// peCertDirAt is the file offset of the certificate-table directory entry.
const peCertDirAt = 0x40 + 24 + 112 + 4*8

// withBrokenSignature appends a well-formed WIN_CERTIFICATE whose PKCS#7 is
// not SignedData: a tampered signature, which must be invalid, not unsigned.
func withBrokenSignature(pe []byte) []byte {
	pe = append([]byte{}, pe...)
	off := len(pe)
	entry := make([]byte, 16)
	binary.LittleEndian.PutUint32(entry, 16)
	binary.LittleEndian.PutUint16(entry[4:], 0x0200) // WIN_CERT_REVISION_2_0
	binary.LittleEndian.PutUint16(entry[6:], 0x0002) // WIN_CERT_TYPE_PKCS_SIGNED_DATA
	copy(entry[8:], []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01})
	binary.LittleEndian.PutUint32(pe[peCertDirAt:], uint32(off))
	binary.LittleEndian.PutUint32(pe[peCertDirAt+4:], 16)
	return append(pe, entry...)
}

// Minimal PKCS#7 shapes for an AppxSignature.p7x fixture.
type tContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type tSignerInfo struct {
	Version                   int
	SID                       asn1.RawValue
	DigestAlgorithm           pkix.AlgorithmIdentifier
	DigestEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedDigest           []byte
}

type tSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      tContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	SignerInfos      []tSignerInfo `asn1:"set"`
}

var (
	tOIDData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	tOIDSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	tOIDSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	tOIDECDSA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// selfSigned returns a code-signing certificate for subject.
func selfSigned(t *testing.T, subject pkix.Name) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: subject, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// p7x is "PKCX" + a SignedData naming cert as its signer (signature bytes
// are filler: the intake check is structural and must say so).
func p7x(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	sid := mustMarshal(t, struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber})
	alg := pkix.AlgorithmIdentifier{Algorithm: tOIDSHA256, Parameters: asn1.NullRawValue}
	sd := tSignedData{Version: 1,
		DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mustMarshal(t, alg)},
		ContentInfo:      tContentInfo{ContentType: tOIDData},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cert.Raw},
		SignerInfos: []tSignerInfo{{Version: 1, SID: asn1.RawValue{FullBytes: sid}, DigestAlgorithm: alg,
			DigestEncryptionAlgorithm: pkix.AlgorithmIdentifier{Algorithm: tOIDECDSA256}, EncryptedDigest: []byte("filler")}}}
	outer := mustMarshal(t, tContentInfo{ContentType: tOIDSignedData,
		Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, sd)}})
	return append([]byte("PKCX"), outer...)
}

func appxManifest(publisher string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Contoso.App" Publisher="` + publisher + `" Version="1.0.0.0" ProcessorArchitecture="x64"/>
</Package>`)
}

func writeZip(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, b := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestVendorCheckerStatuses(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	publisher := "CN=Contoso Software, O=Contoso, S=Washington, C=US"
	cert := selfSigned(t, pkix.Name{CommonName: "Contoso Software", Organization: []string{"Contoso"}, Province: []string{"Washington"}, Country: []string{"US"}})
	other := selfSigned(t, pkix.Name{CommonName: "Mallory Ltd", Organization: []string{"Mallory"}, Country: []string{"US"}})
	msix := func(name string, files map[string][]byte) string {
		p := filepath.Join(dir, name)
		writeZip(t, p, files)
		return p
	}

	cases := []struct {
		name, path string
		pkg        manifest.Package
		status     string
		signer     string
		reason     string // substring of the reason
	}{
		{"unsigned exe", write("setup.exe", minimalPE([]byte("installer body"))), manifest.Package{Kind: "exe"}, VendorUnsigned, "", "no Authenticode"},
		{"tampered exe", write("tampered.exe", withBrokenSignature(minimalPE([]byte("installer body")))), manifest.Package{Kind: "exe"}, VendorInvalid, "", "Authenticode"},
		{"not a PE", write("fake.exe", []byte(strings.Repeat("not a pe file ", 10))), manifest.Package{Kind: "exe"}, VendorInvalid, "", "not a PE"},
		{"msu", write("windows10.0-kb5044273-x64.msu", []byte("cab")), manifest.Package{Kind: "msu"}, VendorUnverified, "", ".msu"},
		{"msi", write("app.msi", []byte("not an msi")), manifest.Package{Kind: "msi"}, VendorUnverified, "", "not verified in-tree"},
		{"zip archive", write("app.zip", []byte("PK")), manifest.Package{Kind: "exe"}, VendorUnverified, "", "archive"},
		{"msix without signature", msix("nosig.msix", map[string][]byte{"AppxManifest.xml": appxManifest(publisher)}),
			manifest.Package{Kind: "msix"}, VendorUnsigned, "", "no AppxSignature.p7x"},
		{"msix without manifest", msix("noman.msix", map[string][]byte{"AppxSignature.p7x": p7x(t, cert)}),
			manifest.Package{Kind: "msix"}, VendorInvalid, "", "no AppxManifest"},
		{"msix bad p7x", msix("badp7x.msix", map[string][]byte{"AppxManifest.xml": appxManifest(publisher), "AppxSignature.p7x": []byte("garbage")}),
			manifest.Package{Kind: "msix"}, VendorInvalid, "", "PKCX"},
		{"msix signer is not the publisher", msix("mismatch.msix", map[string][]byte{"AppxManifest.xml": appxManifest(publisher), "AppxSignature.p7x": p7x(t, other)}),
			manifest.Package{Kind: "msix"}, VendorInvalid, "", "does not match publisher"},
		{"msix bundle manifest disagrees", msix("claim.msix", map[string][]byte{"AppxManifest.xml": appxManifest(publisher), "AppxSignature.p7x": p7x(t, cert)}),
			manifest.Package{Kind: "msix", Msix: &manifest.Msix{Publisher: "CN=Someone Else"}}, VendorInvalid, "", "manifest says publisher"},
		// Structural pass: never "valid".
		{"msix structural pass", msix("ok.msix", map[string][]byte{"AppxManifest.xml": appxManifest(publisher), "AppxSignature.p7x": p7x(t, cert)}),
			manifest.Package{Kind: "msix", Msix: &manifest.Msix{Publisher: "C=US, S=Washington, O=Contoso, CN=Contoso Software"}}, VendorUnverified, "Contoso Software", "structural check only"},
	}
	now := time.Date(2026, 10, 16, 9, 30, 0, 0, time.UTC)
	vc := VendorChecker{Roots: x509.NewCertPool(), Now: func() time.Time { return now }}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vs, why := vc.check(c.path, c.pkg)
			if vs.Status != c.status || vs.Signer != c.signer || !strings.Contains(why, c.reason) {
				t.Fatalf("got %+v (%s), want status %s signer %q reason containing %q", vs, why, c.status, c.signer, c.reason)
			}
			if vs.CheckedAt != now.Format(time.RFC3339) {
				t.Fatalf("checked_at %q", vs.CheckedAt)
			}
			if got := vc.Check(c.path, c.pkg.Kind); c.pkg.Msix == nil && got != vs {
				t.Fatalf("Check = %+v, check = %+v", got, vs)
			}
		})
	}
}

func TestVendorCheckerRejects(t *testing.T) {
	strict := VendorChecker{RequireValid: true}
	lax := VendorChecker{}
	for _, s := range []string{VendorInvalid, VendorUnsigned} {
		if !strict.Rejects(s) || lax.Rejects(s) {
			t.Errorf("%s: strict %v lax %v", s, strict.Rejects(s), lax.Rejects(s))
		}
	}
	for _, s := range []string{VendorValid, VendorUnverified} {
		if strict.Rejects(s) {
			t.Errorf("%s rejected under RequireValid", s)
		}
	}
}

func TestSamePublisher(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
			"C=US, ST=Washington, L=Redmond, O=Microsoft Corporation, CN=Microsoft Corporation", true},
		{`CN="Contoso, Inc.", O=Contoso`, `O=Contoso, CN=Contoso\, Inc.`, true},
		{"CN=Contoso", "CN=Contoso, O=Contoso", false},
		{"CN=Contoso", "CN=contoso", false},
		{"", "", false},
	}
	for _, c := range cases {
		if got := samePublisher(c.a, c.b); got != c.want {
			t.Errorf("samePublisher(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
