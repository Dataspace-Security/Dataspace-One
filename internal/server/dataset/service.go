// Package dataset turns an uploaded CSV into an exact-match index.
//
// The whole point of this package is what it does not do. The CSV is read from
// the request body a row at a time, hashed into a Bloom filter, and dropped. It
// is never written to disk, never buffered whole in memory, never logged, and
// there is no field on any struct here that could hold it. A tenant's customer
// list is the most valuable thing they will ever hand us and the shortest path
// to ending the company; the safest way to hold it is not to.
package dataset

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dlp/internal/edm"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/google/uuid"
)

// Limits on an upload.
const (
	// MaxRows is what one dataset may contain. The ceiling comes from the index
	// size limit, not from anything about the CSV: past this the Bloom filter
	// no longer fits in a policy bundle.
	MaxRows = 200_000
	// MaxUploadBytes bounds the request body regardless of row count, so a
	// single enormous field cannot be used to exhaust the server.
	MaxUploadBytes = 64 << 20
)

var (
	ErrNoHeader    = errors.New("dataset: the first row must name the columns")
	ErrNoRows      = errors.New("dataset: the file has a header and no rows")
	ErrTooManyRows = fmt.Errorf("dataset: more than %d rows", MaxRows)
	ErrBadName     = errors.New("dataset: name must be lowercase letters, digits, hyphen or underscore")
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

// Service builds and stores indexes.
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

// Summary is what an upload produced. Counts, never content.
type Summary struct {
	Name      string   `json:"name"`
	Fields    []string `json:"fields"`
	Rows      int      `json:"rows"`
	Indexed   int      `json:"indexed"`
	SizeBytes int      `json:"size_bytes"`
	// Skipped is rows that contributed nothing -- every column empty or too
	// short to index. Reported because a tenant whose export has the wrong
	// delimiter gets "50000 rows, 0 indexed" rather than a silent success.
	Skipped int `json:"skipped"`
}

// Build reads a CSV and stores the resulting index.
//
// `expectedRows` sizes the filter. It is taken from the caller rather than by
// counting first, because counting means holding the file, and holding the file
// is the thing this package exists to avoid. An under-estimate costs accuracy,
// not correctness, and the summary reports the real count so a tenant can see
// they under-declared.
func (s *Service) Build(ctx context.Context, tenantID uuid.UUID, name string,
	expectedRows int, body io.Reader, by *uuid.UUID) (Summary, error) {

	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRE.MatchString(name) {
		return Summary{}, ErrBadName
	}

	reader := csv.NewReader(io.LimitReader(body, MaxUploadBytes))
	// Rows with the wrong number of columns are the norm in a hand-edited
	// export; FieldsPerRecord = -1 accepts them and AddRow ignores the extras.
	reader.FieldsPerRecord = -1
	reader.ReuseRecord = true

	header, err := reader.Read()
	if err != nil {
		return Summary{}, ErrNoHeader
	}
	fields := make([]string, 0, len(header))
	for _, h := range header {
		fields = append(fields, strings.TrimSpace(h))
	}

	salt := make([]byte, edm.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return Summary{}, fmt.Errorf("dataset: generate salt: %w", err)
	}

	if expectedRows < 1 {
		expectedRows = 1000
	}
	if expectedRows > MaxRows {
		return Summary{}, ErrTooManyRows
	}

	builder, err := edm.NewBuilder(name, fields, expectedRows, salt)
	if err != nil {
		return Summary{}, err
	}

	summary := Summary{Name: name, Fields: fields}
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// A malformed row is not a reason to lose the upload. The count of
			// skipped rows is what tells the tenant their export is wrong.
			summary.Skipped++
			continue
		}

		summary.Rows++
		if summary.Rows > MaxRows {
			return Summary{}, ErrTooManyRows
		}

		before := builder.Records()
		builder.AddRow(row)
		if builder.Records() == before {
			summary.Skipped++
		}
	}

	if summary.Rows == 0 {
		return Summary{}, ErrNoRows
	}

	index := builder.Build()
	summary.Indexed = index.Records
	summary.SizeBytes = len(index.Bits)

	sealed, err := s.sealer.Seal(ctx, salt)
	if err != nil {
		return Summary{}, fmt.Errorf("dataset: seal salt: %w", err)
	}

	if _, err := s.db.PutDataset(ctx, store.Dataset{
		TenantID: tenantID, Name: name, Fields: fields,
		Records: index.Records, Bits: index.Bits, Hashes: index.Hashes,
		SaltSealed: sealed, CreatedBy: by,
	}); err != nil {
		return Summary{}, err
	}

	return summary, nil
}

// Indexes loads named datasets and unseals their salts, for bundle compilation.
func (s *Service) Indexes(ctx context.Context, tenantID uuid.UUID, names []string) ([]edm.Index, error) {
	stored, err := s.db.LoadDatasets(ctx, tenantID, names)
	if err != nil {
		return nil, err
	}

	out := make([]edm.Index, 0, len(stored))
	for _, d := range stored {
		salt, err := s.sealer.Open(ctx, d.SaltSealed)
		if err != nil {
			return nil, fmt.Errorf("dataset: unseal salt for %q: %w", d.Name, err)
		}
		out = append(out, edm.Index{
			Dataset: d.Name,
			Fields:  d.Fields,
			Records: d.Records,
			Bits:    d.Bits,
			Hashes:  d.Hashes,
			Salt:    salt,
		})
	}
	return out, nil
}
