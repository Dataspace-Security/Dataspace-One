// Package crx builds and reads CRX3 packages, the signed archive Chrome and
// Edge install an extension from when it does not come from a store.
//
// It exists because the build has no Chrome to run `--pack-extension` with,
// and because the server reads the package it serves (to write the update
// manifest that names it) rather than trusting a second file to agree with it.
//
// # The format
//
//	"Cr24" | uint32le 3 | uint32le len(header) | header | zip
//
// header is a CrxFileHeader protocol buffer (Chromium's
// components/crx_file/crx3.proto):
//
//	message CrxFileHeader {
//	  repeated AsymmetricKeyProof sha256_with_rsa = 2;
//	  repeated AsymmetricKeyProof sha256_with_ecdsa = 3;
//	  optional bytes signed_header_data = 10000;   // a serialised SignedData
//	}
//	message AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
//	message SignedData { bytes crx_id = 1; }
//
// Each signature is over "CRX3 SignedData\x00" | uint32le len(signed_header_data)
// | signed_header_data | zip. crx_id is the first 16 bytes of the SHA-256 of the
// public key (DER SubjectPublicKeyInfo), and the extension ID is those bytes
// written in hex with the digits 0-f mapped to the letters a-p. Chrome refuses
// a package with no proof by a key whose hash is crx_id.
//
// Only RSA keys are produced and only RSA proofs are verified: the store adds
// its own ECDSA proof to packages it publishes, and a package built here never
// carries one.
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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	magic         = "Cr24"
	formatVersion = 3
	signContext   = "CRX3 SignedData\x00"

	fieldRSAProof   = 2
	fieldECDSAProof = 3
	fieldSignedData = 10000
	fieldPublicKey  = 1
	fieldSignature  = 2
	fieldCrxID      = 1

	// maxHeader bounds what Parse will read as a header. Chrome's own limit is
	// far smaller than this in practice; a header this big is not a CRX.
	maxHeader = 1 << 20
)

// ID is the extension ID for a DER-encoded SubjectPublicKeyInfo.
func ID(publicKeyDER []byte) string {
	sum := sha256.Sum256(publicKeyDER)
	return idFromBytes(sum[:16])
}

func idFromBytes(b []byte) string {
	h := hex.EncodeToString(b)
	out := make([]byte, len(h))
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= '0' && c <= '9':
			out[i] = 'a' + (c - '0')
		default:
			out[i] = 'a' + 10 + (c - 'a')
		}
	}
	return string(out)
}

// IDFromManifestKey is the ID Chrome gives an unpacked extension whose
// manifest carries `key` (base64 of the DER public key).
func IDFromManifestKey(key string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil {
		return "", fmt.Errorf("crx: manifest key is not base64: %w", err)
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return "", fmt.Errorf("crx: manifest key is not a public key: %w", err)
	}
	return ID(der), nil
}

// LoadPrivateKey reads an RSA private key in PEM, PKCS#8 or PKCS#1.
func LoadPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("crx: no PEM block in the key")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("crx: the key is not an RSA key")
		}
		return rk, nil
	}
	k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("crx: parse the key: %w", err)
	}
	return k, nil
}

// PublicKeyDER is the SubjectPublicKeyInfo of key, the bytes the ID is
// derived from and the manifest's `key` is the base64 of.
func PublicKeyDER(key *rsa.PrivateKey) ([]byte, error) {
	return x509.MarshalPKIXPublicKey(&key.PublicKey)
}

// Pack signs an extension archive into a CRX3 package.
//
// RSA PKCS#1 v1.5 signatures are deterministic, so the same archive and key
// always produce the same bytes.
func Pack(archive []byte, key *rsa.PrivateKey) ([]byte, error) {
	pub, err := PublicKeyDER(key)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	signedData := appendBytesField(nil, fieldCrxID, sum[:16])

	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest(signedData, archive))
	if err != nil {
		return nil, fmt.Errorf("crx: sign: %w", err)
	}
	proof := appendBytesField(nil, fieldPublicKey, pub)
	proof = appendBytesField(proof, fieldSignature, sig)

	header := appendBytesField(nil, fieldRSAProof, proof)
	header = appendBytesField(header, fieldSignedData, signedData)

	var out bytes.Buffer
	out.WriteString(magic)
	_ = binary.Write(&out, binary.LittleEndian, uint32(formatVersion))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(header)))
	out.Write(header)
	out.Write(archive)
	return out.Bytes(), nil
}

func digest(signedData, archive []byte) []byte {
	h := sha256.New()
	h.Write([]byte(signContext))
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(signedData)))
	h.Write(n[:])
	h.Write(signedData)
	h.Write(archive)
	return h.Sum(nil)
}

// Package is a parsed and verified CRX3.
type Package struct {
	// ID is the extension ID the package declares and has a proof for.
	ID string
	// PublicKey is the DER key of that proof.
	PublicKey []byte
	// Archive is the zip after the header.
	Archive []byte
	// Manifest is manifest.json from the archive.
	Manifest Manifest
}

// Manifest is the part of manifest.json the server needs.
type Manifest struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Key     string `json:"key"`
}

// Parse reads a CRX3 package and checks it the way Chrome does before
// installing one: the header is well formed, it declares an ID, and an RSA
// proof by the key with that ID verifies over the archive. It also reads the
// archive's manifest.json, and refuses a manifest whose `key` names a
// different extension, which Chrome would install under the package's ID
// while every policy names the manifest's.
func Parse(b []byte) (*Package, error) {
	if len(b) < 12 || string(b[:4]) != magic {
		return nil, errors.New("crx: not a CRX file")
	}
	if v := binary.LittleEndian.Uint32(b[4:8]); v != formatVersion {
		return nil, fmt.Errorf("crx: format version %d, want 3", v)
	}
	n := binary.LittleEndian.Uint32(b[8:12])
	if n > maxHeader || uint64(n) > uint64(len(b)-12) {
		return nil, errors.New("crx: header length is out of range")
	}
	header, archive := b[12:12+n], b[12+n:]

	var proofs [][]byte
	var signedData []byte
	if err := walk(header, func(field int, val []byte) error {
		switch field {
		case fieldRSAProof:
			proofs = append(proofs, val)
		case fieldSignedData:
			signedData = val
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("crx: header: %w", err)
	}
	var crxID []byte
	if err := walk(signedData, func(field int, val []byte) error {
		if field == fieldCrxID {
			crxID = val
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("crx: signed data: %w", err)
	}
	if len(crxID) != 16 {
		return nil, errors.New("crx: no crx_id in the signed header data")
	}

	d := digest(signedData, archive)
	var verified []byte
	for _, p := range proofs {
		var pub, sig []byte
		if err := walk(p, func(field int, val []byte) error {
			switch field {
			case fieldPublicKey:
				pub = val
			case fieldSignature:
				sig = val
			}
			return nil
		}); err != nil {
			return nil, fmt.Errorf("crx: proof: %w", err)
		}
		sum := sha256.Sum256(pub)
		if !bytes.Equal(sum[:16], crxID) {
			continue
		}
		k, err := x509.ParsePKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("crx: proof key: %w", err)
		}
		rk, ok := k.(*rsa.PublicKey)
		if !ok {
			continue
		}
		if err := rsa.VerifyPKCS1v15(rk, crypto.SHA256, d, sig); err != nil {
			return nil, errors.New("crx: the signature does not verify")
		}
		verified = pub
		break
	}
	if verified == nil {
		return nil, errors.New("crx: no proof by the key the package's ID names")
	}

	pkg := &Package{ID: idFromBytes(crxID), PublicKey: verified, Archive: archive}
	m, err := readManifest(archive)
	if err != nil {
		return nil, err
	}
	if m.Key != "" {
		id, err := IDFromManifestKey(m.Key)
		if err != nil {
			return nil, err
		}
		if id != pkg.ID {
			return nil, fmt.Errorf("crx: manifest key is extension %s but the package is signed as %s", id, pkg.ID)
		}
	}
	pkg.Manifest = m
	return pkg, nil
}

func readManifest(archive []byte) (Manifest, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return Manifest{}, fmt.Errorf("crx: archive: %w", err)
	}
	f, err := zr.Open("manifest.json")
	if err != nil {
		return Manifest{}, errors.New("crx: the archive has no manifest.json")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return Manifest{}, fmt.Errorf("crx: read manifest.json: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("crx: manifest.json: %w", err)
	}
	if m.Version == "" {
		return Manifest{}, errors.New("crx: manifest.json has no version")
	}
	return m, nil
}

// ZipDir archives every regular file under dir, deterministically: sorted
// names, a fixed timestamp and fixed modes, so the same tree packs to the same
// bytes on any machine.
func ZipDir(dir string) ([]byte, error) {
	var names []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			names = append(names, filepath.ToSlash(rel))
		} else if !d.IsDir() {
			return fmt.Errorf("crx: %s is not a regular file", p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	stamp := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return nil, err
		}
		h := &zip.FileHeader{Name: path.Clean(name), Method: zip.Deflate, Modified: stamp}
		h.SetMode(0o644)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(body); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// --- the few protocol-buffer bits this needs ------------------------------

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

// appendBytesField appends a length-delimited field (wire type 2).
func appendBytesField(b []byte, field int, val []byte) []byte {
	b = appendVarint(b, uint64(field)<<3|2)
	b = appendVarint(b, uint64(len(val)))
	return append(b, val...)
}

func readVarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1, nil
		}
	}
	return 0, 0, errors.New("bad varint")
}

// walk calls fn for every length-delimited field in b, and skips varint and
// fixed-width fields. Anything else is an error.
func walk(b []byte, fn func(field int, val []byte) error) error {
	for len(b) > 0 {
		tag, n, err := readVarint(b)
		if err != nil {
			return err
		}
		b = b[n:]
		field, wire := int(tag>>3), tag&7
		switch wire {
		case 0:
			_, n, err := readVarint(b)
			if err != nil {
				return err
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return errors.New("truncated field")
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return errors.New("truncated field")
			}
			b = b[4:]
		case 2:
			l, n, err := readVarint(b)
			if err != nil {
				return err
			}
			b = b[n:]
			if l > uint64(len(b)) {
				return errors.New("truncated field")
			}
			if err := fn(field, b[:l]); err != nil {
				return err
			}
			b = b[l:]
		default:
			return fmt.Errorf("unsupported wire type %d", wire)
		}
	}
	return nil
}

// PrivateKey is the key type packages are signed with.
type PrivateKey = rsa.PrivateKey
