// Package filecrypt is the encrypted-file format the encrypt verdict writes
// (".dssenc"): a file only the workspace's managed devices (and, for
// recovery, its owners through the console) can open.
//
// Layout:
//
//	"DSSENC1\n"                     magic
//	uint32 big-endian, then JSON    header (key id, tenant, name, size, sha256)
//	7 random bytes                  nonce prefix
//	chunks                          AES-256-GCM of up to ChunkSize plaintext
//
// Each chunk's nonce is prefix || chunk counter (4 bytes) || last flag
// (1 byte), and its additional data is the header, so chunks cannot be
// reordered, dropped, moved between files, or the file truncated at a chunk
// boundary (the final chunk alone carries the last flag). The plaintext's
// SHA-256 in the header is checked once decryption ends. Memory use is one
// chunk whatever the file's size.
package filecrypt

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Magic starts every encrypted file.
const Magic = "DSSENC1\n"

// Extension is added to an encrypted file's name.
const Extension = ".dssenc"

// ChunkSize is the plaintext per chunk.
const ChunkSize = 64 << 10

const maxHeader = 4 << 10

var (
	ErrNotEncrypted = errors.New("filecrypt: not a DSS ONE encrypted file")
	ErrUnknownKey   = errors.New("filecrypt: encrypted with a key this device does not hold")
	ErrDamaged      = errors.New("filecrypt: the file is damaged or was altered")
)

// Header describes the encrypted content.
type Header struct {
	Version  int       `json:"v"`
	KeyID    string    `json:"key_id"`
	TenantID string    `json:"tenant_id"`
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	SHA256   string    `json:"sha256"`
	Created  time.Time `json:"created_at"`
}

// Key is one workspace file key.
type Key struct {
	ID  string
	Key []byte // 32 bytes
}

// Keyring finds a key by id.
type Keyring interface {
	FileKey(id string) ([]byte, bool)
}

// Keys is a simple Keyring.
type Keys map[string][]byte

func (k Keys) FileKey(id string) ([]byte, bool) { b, ok := k[id]; return b, ok }

func nonce(prefix []byte, i uint32, last bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[7:11], i)
	if last {
		n[11] = 1
	}
	return n
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("filecrypt: a file key is 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Encrypt reads src (size bytes, already hashed to sum by the caller or
// computed here when sum is empty) and writes the encrypted file to dst.
// The plaintext is read twice when sum is empty: once to hash, once to seal;
// src must then be an io.ReadSeeker.
func Encrypt(dst io.Writer, src io.Reader, key Key, h Header) error {
	aead, err := gcm(key.Key)
	if err != nil {
		return err
	}
	h.Version, h.KeyID = 1, key.ID
	if h.Created.IsZero() {
		h.Created = time.Now().UTC()
	}
	if h.SHA256 == "" {
		rs, ok := src.(io.ReadSeeker)
		if !ok {
			return errors.New("filecrypt: need the content's SHA-256 or a seekable source")
		}
		sum := sha256.New()
		n, err := io.Copy(sum, rs)
		if err != nil {
			return err
		}
		h.Size, h.SHA256 = n, hex.EncodeToString(sum.Sum(nil))
		if _, err := rs.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	hdr, err := json.Marshal(h)
	if err != nil {
		return err
	}
	prefix := make([]byte, 7)
	if _, err := rand.Read(prefix); err != nil {
		return err
	}
	w := bufio.NewWriter(dst)
	w.WriteString(Magic)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(hdr))) // #nosec G115 -- a marshalled header of a few hundred bytes
	w.Write(l[:])
	w.Write(hdr)
	w.Write(prefix)

	buf := make([]byte, ChunkSize)
	next := make([]byte, ChunkSize)
	n, err := io.ReadFull(src, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	var written int64
	for i := uint32(0); ; i++ {
		m, err := io.ReadFull(src, next)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		last := m == 0
		w.Write(aead.Seal(nil, nonce(prefix, i, last), buf[:n], hdr))
		written += int64(n)
		if last {
			break
		}
		if i == ^uint32(0) {
			return errors.New("filecrypt: file too large")
		}
		buf, next, n = next, buf, m
	}
	if written != h.Size {
		return fmt.Errorf("filecrypt: the file changed while it was encrypted (%d bytes, expected %d)", written, h.Size)
	}
	return w.Flush()
}

// ReadHeader reads and checks the magic and header, leaving r at the nonce.
func ReadHeader(r io.Reader) (Header, []byte, error) {
	m := make([]byte, len(Magic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != Magic {
		return Header{}, nil, ErrNotEncrypted
	}
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return Header{}, nil, ErrDamaged
	}
	hl := binary.BigEndian.Uint32(l[:])
	if hl == 0 || hl > maxHeader {
		return Header{}, nil, ErrDamaged
	}
	hdr := make([]byte, hl)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Header{}, nil, ErrDamaged
	}
	var h Header
	if err := json.Unmarshal(hdr, &h); err != nil || h.Version != 1 || h.KeyID == "" {
		return Header{}, nil, ErrDamaged
	}
	return h, hdr, nil
}

// Decrypt writes the plaintext of the encrypted file in src to dst. dst
// receives plaintext only chunk by chunk as each authenticates; a damaged
// file stops with ErrDamaged, and the caller must discard what dst holds.
func Decrypt(dst io.Writer, src io.Reader, keys Keyring) (Header, error) {
	r := bufio.NewReaderSize(src, ChunkSize+64)
	h, hdr, err := ReadHeader(r)
	if err != nil {
		return Header{}, err
	}
	key, ok := keys.FileKey(h.KeyID)
	if !ok {
		return h, ErrUnknownKey
	}
	aead, err := gcm(key)
	if err != nil {
		return h, err
	}
	prefix := make([]byte, 7)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return h, ErrDamaged
	}
	sum := sha256.New()
	out := io.MultiWriter(dst, sum)
	sealed := make([]byte, ChunkSize+aead.Overhead())
	var total int64
	for i := uint32(0); ; i++ {
		n, err := io.ReadFull(r, sealed)
		if err != nil && err != io.ErrUnexpectedEOF {
			return h, ErrDamaged
		}
		_, perr := r.Peek(1)
		last := perr == io.EOF
		plain, oerr := aead.Open(nil, nonce(prefix, i, last), sealed[:n], hdr)
		if oerr != nil {
			return h, ErrDamaged
		}
		if _, err := out.Write(plain); err != nil {
			return h, err
		}
		total += int64(len(plain))
		if last {
			break
		}
	}
	if total != h.Size || hex.EncodeToString(sum.Sum(nil)) != h.SHA256 {
		return h, ErrDamaged
	}
	return h, nil
}

// IsEncrypted reports whether b starts with the format's magic.
func IsEncrypted(b []byte) bool { return bytes.HasPrefix(b, []byte(Magic)) }
