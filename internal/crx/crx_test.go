package crx

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// A throwaway key, generated per test run. The real signing key never exists
// in this repository.
var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func throwawayKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		testKey = k
	})
	return testKey
}

func extensionDir(t *testing.T, manifest string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"manifest.json":  manifest,
		"background.js":  "// bg\n",
		"content.js":     "// content\n",
		"icons/icon.png": "png",
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestIDMapping(t *testing.T) {
	if got := idFromBytes([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}); got != "abcdefghijklmnop" {
		t.Errorf("idFromBytes = %s", got)
	}
}

// TestPackIsAValidCRX3 parses a package by hand, field by field, against the
// published format rather than with this package's own Parse, so a mistake
// shared by Pack and Parse cannot hide.
func TestPackIsAValidCRX3(t *testing.T) {
	key := throwawayKey(t)
	archive, err := ZipDir(extensionDir(t, `{"manifest_version":3,"name":"x","version":"1.2.3"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Pack(archive, key)
	if err != nil {
		t.Fatal(err)
	}

	if string(b[:4]) != "Cr24" {
		t.Fatalf("magic %q", b[:4])
	}
	if v := binary.LittleEndian.Uint32(b[4:8]); v != 3 {
		t.Fatalf("version %d", v)
	}
	n := binary.LittleEndian.Uint32(b[8:12])
	header := b[12 : 12+n]
	if !bytes.Equal(b[12+n:], archive) {
		t.Fatal("the archive does not follow the header unchanged")
	}

	// CrxFileHeader: field 2 (sha256_with_rsa), then field 10000.
	pub, _ := PublicKeyDER(key)
	sum := sha256.Sum256(pub)
	fields := map[int][][]byte{}
	if err := walk(header, func(f int, v []byte) error { fields[f] = append(fields[f], v); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(fields[2]) != 1 || len(fields[10000]) != 1 || len(fields) != 2 {
		t.Fatalf("header fields %v", keysOf(fields))
	}
	// The tag of field 10000, wire type 2, is the varint 0x82 0xf1 0x04.
	if !bytes.Contains(header, []byte{0x82, 0xf1, 0x04}) {
		t.Error("signed_header_data is not encoded as field 10000")
	}
	signed := fields[10000][0]
	if want := append([]byte{0x0a, 16}, sum[:16]...); !bytes.Equal(signed, want) {
		t.Errorf("SignedData = %x, want %x", signed, want)
	}
	var proofPub, sig []byte
	_ = walk(fields[2][0], func(f int, v []byte) error {
		if f == 1 {
			proofPub = v
		} else if f == 2 {
			sig = v
		}
		return nil
	})
	if !bytes.Equal(proofPub, pub) {
		t.Error("the proof does not carry the signing key")
	}
	// The signature is over the documented message.
	msg := []byte("CRX3 SignedData\x00")
	msg = binary.LittleEndian.AppendUint32(msg, uint32(len(signed)))
	msg = append(msg, signed...)
	msg = append(msg, archive...)
	h := sha256.Sum256(msg)
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, h[:], sig); err != nil {
		t.Errorf("signature does not verify over the CRX3 message: %v", err)
	}

	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != ID(pub) || p.Manifest.Version != "1.2.3" {
		t.Errorf("Parse = %s %s", p.ID, p.Manifest.Version)
	}
}

func keysOf(m map[int][][]byte) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestPackIsDeterministic(t *testing.T) {
	key := throwawayKey(t)
	dir := extensionDir(t, `{"manifest_version":3,"name":"x","version":"1.0.0"}`)
	a1, _ := ZipDir(dir)
	a2, _ := ZipDir(dir)
	c1, _ := Pack(a1, key)
	c2, _ := Pack(a2, key)
	if !bytes.Equal(c1, c2) {
		t.Error("the same tree and key packed to different bytes")
	}
	zr, err := zip.NewReader(bytes.NewReader(a1), int64(len(a1)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "background.js,content.js,icons/icon.png,manifest.json" {
		t.Errorf("archive names %v", names)
	}
}

func TestParseRefusesTampering(t *testing.T) {
	key := throwawayKey(t)
	archive, _ := ZipDir(extensionDir(t, `{"manifest_version":3,"name":"x","version":"1.0.0"}`))
	good, _ := Pack(archive, key)

	flipped := bytes.Clone(good)
	flipped[len(flipped)-30] ^= 0xff
	if _, err := Parse(flipped); err == nil {
		t.Error("a modified archive parsed")
	}
	if _, err := Parse(good[:20]); err == nil {
		t.Error("a truncated package parsed")
	}
	if _, err := Parse(append([]byte("PK\x03\x04"), good[4:]...)); err == nil {
		t.Error("a zip parsed as a CRX")
	}

	// Signed by one key, claiming another's ID: no proof matches.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherPub, _ := PublicKeyDER(other)
	osum := sha256.Sum256(otherPub)
	b, _ := Pack(archive, key)
	n := binary.LittleEndian.Uint32(b[8:12])
	pub, _ := PublicKeyDER(key)
	sum := sha256.Sum256(pub)
	header := bytes.Replace(b[12:12+n], sum[:16], osum[:16], 1)
	forged := append(append(bytes.Clone(b[:12]), header...), archive...)
	if _, err := Parse(forged); err == nil {
		t.Error("a package claiming another key's ID parsed")
	}
}

func TestParseRefusesAManifestKeyForAnotherExtension(t *testing.T) {
	key := throwawayKey(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherPub, _ := PublicKeyDER(other)
	manifest := `{"manifest_version":3,"name":"x","version":"1.0.0","key":"` +
		base64.StdEncoding.EncodeToString(otherPub) + `"}`
	archive, _ := ZipDir(extensionDir(t, manifest))
	b, _ := Pack(archive, key)
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "manifest key") {
		t.Errorf("Parse = %v, want a manifest key mismatch", err)
	}

	pub, _ := PublicKeyDER(key)
	manifest = `{"manifest_version":3,"name":"x","version":"1.0.0","key":"` +
		base64.StdEncoding.EncodeToString(pub) + `"}`
	archive, _ = ZipDir(extensionDir(t, manifest))
	b, _ = Pack(archive, key)
	if _, err := Parse(b); err != nil {
		t.Errorf("a matching manifest key: %v", err)
	}
}

func TestLoadPrivateKeyFormats(t *testing.T) {
	key := throwawayKey(t)
	p8, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, block := range map[string]*pem.Block{
		"pkcs8": {Type: "PRIVATE KEY", Bytes: p8},
		"pkcs1": {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
	} {
		got, err := LoadPrivateKey(pem.EncodeToMemory(block))
		if err != nil || !got.Equal(key) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadPrivateKey([]byte("nope")); err == nil {
		t.Error("garbage loaded as a key")
	}
}

func TestUpdateXML(t *testing.T) {
	crxBytes := []byte("pretend crx")
	out := UpdateXML("abcdefghijklmnopabcdefghijklmnop", "1.0.0",
		"https://one.example.com/downloads/extension/dssone.crx", crxBytes)
	var doc struct {
		XMLName  xml.Name `xml:"http://www.google.com/update2/response gupdate"`
		Protocol string   `xml:"protocol,attr"`
		App      struct {
			AppID string `xml:"appid,attr"`
			Check struct {
				Codebase string `xml:"codebase,attr"`
				Version  string `xml:"version,attr"`
				Hash     string `xml:"hash_sha256,attr"`
			} `xml:"updatecheck"`
		} `xml:"app"`
	}
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sum := sha256.Sum256(crxBytes)
	if doc.Protocol != "2.0" || doc.App.AppID != "abcdefghijklmnopabcdefghijklmnop" ||
		doc.App.Check.Codebase != "https://one.example.com/downloads/extension/dssone.crx" ||
		doc.App.Check.Version != "1.0.0" || doc.App.Check.Hash != hex.EncodeToString(sum[:]) {
		t.Errorf("update.xml = %+v", doc)
	}
	if bytes.Contains(UpdateXML("a", "1", "https://x/'><evil", nil), []byte("'><evil")) {
		t.Error("an attribute value was not escaped")
	}
}
