// Package fingerprint builds and stores document fingerprints: an upload is
// read, shingled, hashed into a Bloom filter, and discarded -- the server
// package, mirroring internal/server/dataset's own split from internal/edm.
// See internal/fingerprint's own package comment for what the filter does
// and does not protect.
package fingerprint

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/extract"
	dlpfingerprint "github.com/dataspace-security/dssone/internal/fingerprint"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Limits on an upload. Smaller than dataset.MaxUploadBytes: a reference
// document is text, not a CRM export, and internal/fingerprint.DefaultMaxBytes
// already bounds what a single scan reads -- an upload past that would index
// shingles a scan could never reach anyway.
const (
	// MaxUploadBytes bounds the request body.
	MaxUploadBytes = 8 << 20
)

var (
	ErrEmpty    = errors.New("fingerprint: the document is empty")
	ErrTooShort = errors.New("fingerprint: document has too few words to fingerprint")
	ErrBadName  = errors.New("fingerprint: name must be lowercase letters, digits, hyphen or underscore")
	// ErrEncrypted is a password-protected document: there is no text to
	// fingerprint, and fingerprinting the ciphertext would match nothing.
	ErrEncrypted = errors.New("fingerprint: the document is password-protected; upload an unprotected copy")
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

// Service builds and stores fingerprints.
type Service struct {
	db     *store.DB
	sealer pki.Sealer
	now    func() time.Time
}

func New(db *store.DB, sealer pki.Sealer, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, sealer: sealer, now: now}
}

// Summary is what an upload produced. A count, never the document.
type Summary struct {
	Name      string `json:"name"`
	Shingles  int    `json:"shingles"`
	SizeBytes int    `json:"size_bytes"`
	// Kind is the document format the text was read from (docx, xlsx, pdf,
	// ...), empty for plain text; Truncated says the extracted text hit the
	// size limit before the end of the document.
	Kind      string `json:"kind,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Build reads a document and stores the resulting fingerprint.
//
// The whole body is read into memory, shingled once, and discarded --
// unlike dataset.Service.Build, which streams a CSV row at a time, because a
// shingle can span whatever the caller's own chunk boundaries would be and
// there is no row-oriented structure to stream along. MaxUploadBytes bounds
// what that costs.
func (s *Service) Build(ctx context.Context, tenantID uuid.UUID, name string,
	body io.Reader, by *uuid.UUID) (Summary, error) {

	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRE.MatchString(name) {
		return Summary{}, ErrBadName
	}

	text, err := io.ReadAll(io.LimitReader(body, MaxUploadBytes+1))
	if err != nil {
		return Summary{}, fmt.Errorf("fingerprint: read document: %w", err)
	}
	if len(text) > MaxUploadBytes {
		return Summary{}, fmt.Errorf("fingerprint: document exceeds the %d byte limit", MaxUploadBytes)
	}
	if len(text) == 0 {
		return Summary{}, ErrEmpty
	}

	// A Word, Excel, PowerPoint, OpenDocument or PDF file is fingerprinted
	// on its text, the same text the agent extracts before it compares a
	// file against fingerprints (internal/agent/decision): fingerprinting
	// the raw bytes of a .docx would shingle deflated XML and match nothing
	// an endpoint ever reads. Anything else is taken as text, as before.
	var kind string
	var truncated bool
	if x, ok := extract.Text(text, MaxUploadBytes); ok {
		if x.Encrypted {
			return Summary{}, ErrEncrypted
		}
		text, kind, truncated = []byte(x.Text), x.Kind, x.Truncated
		if len(text) == 0 {
			return Summary{}, ErrEmpty
		}
	}

	salt := make([]byte, edm.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return Summary{}, fmt.Errorf("fingerprint: generate salt: %w", err)
	}

	// A rough word count divided by the shingle width sizes the filter --
	// see internal/fingerprint.NewBuilder's own comment for why an estimate
	// is enough.
	expected := len(text)/6/dlpfingerprint.Words + 1
	builder, err := dlpfingerprint.NewBuilder(name, expected, salt)
	if err != nil {
		return Summary{}, err
	}

	builder.AddText(string(text))
	// text is not referenced again past this point -- the whole reason to
	// build the string once rather than streaming is to shingle it in one
	// pass, not to hold onto it afterwards.
	text = nil

	if builder.Shingles() == 0 {
		return Summary{}, ErrTooShort
	}

	index := builder.Build()
	summary := Summary{Name: name, Shingles: index.Shingles, SizeBytes: len(index.Bits),
		Kind: kind, Truncated: truncated}

	sealed, err := s.sealer.Seal(ctx, salt)
	if err != nil {
		return Summary{}, fmt.Errorf("fingerprint: seal salt: %w", err)
	}

	if _, err := s.db.PutFingerprint(ctx, store.Fingerprint{
		TenantID: tenantID, Name: name, Shingles: index.Shingles,
		Bits: index.Bits, Hashes: index.Hashes, SaltSealed: sealed,
		Passages: index.Passages, CreatedBy: by,
	}); err != nil {
		return Summary{}, err
	}

	return summary, nil
}

// Indexes loads every one of a tenant's fingerprints and unseals their
// salts, for bundle compilation.
//
// Unlike dataset.Service's own Indexes, there is no name list: v1 has no
// policy condition that selects a fingerprint by name (see
// internal/agent/decision/fingerprints.go), so a bundle always carries all
// of a tenant's configured fingerprints.
func (s *Service) Indexes(ctx context.Context, tenantID uuid.UUID) ([]dlpfingerprint.Index, error) {
	stored, err := s.db.LoadFingerprints(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	out := make([]dlpfingerprint.Index, 0, len(stored))
	for _, f := range stored {
		salt, err := s.sealer.Open(ctx, f.SaltSealed)
		if err != nil {
			return nil, fmt.Errorf("fingerprint: unseal salt for %q: %w", f.Name, err)
		}
		out = append(out, dlpfingerprint.Index{
			Name: f.Name, Shingles: f.Shingles,
			Bits: f.Bits, Hashes: f.Hashes, Salt: salt,
			Passages: f.Passages,
		})
	}
	return out, nil
}
