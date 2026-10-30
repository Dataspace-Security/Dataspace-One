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
	"bufio"
	"context"
	"crypto/rand"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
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
	// ErrHeaderLooksLikeData is an export with no header row: its first record
	// would be taken as the column names and silently left out of the index.
	ErrHeaderLooksLikeData = errors.New("dataset: the first row looks like a record, not column names; " +
		"add a header row naming the columns (for example name,pan,email)")
)

// delimiters are the separators detectDelimiter chooses between: comma, and
// the three a spreadsheet or database export most often uses instead.
var delimiters = []rune{',', ';', '\t', '|'}

// detectDelimiter picks the separator the header line uses most. Excel writes
// semicolons wherever a comma is the decimal separator, and read as commas
// such a file is one column -- which the two-field record rule never matches.
func detectDelimiter(header string) rune {
	best, bestCount := ',', 0
	for _, d := range delimiters {
		if n := strings.Count(header, string(d)); n > bestCount {
			best, bestCount = d, n
		}
	}
	return best
}

// digitRun finds four or more digits in a row: part of a phone, account or
// identity number, and in nobody's idea of a column name.
var digitRun = regexp.MustCompile(`[0-9]{4,}`)

// headerLooksLikeData reports the first header cell that is a value rather
// than a name -- an email address, or a long run of digits.
func headerLooksLikeData(fields []string) (string, bool) {
	for _, f := range fields {
		if strings.Contains(f, "@") || digitRun.MatchString(f) {
			return f, true
		}
	}
	return "", false
}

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
	// Linked is whether matches will require their values to come from one
	// record. False only when the dataset was too wide or too large for the
	// pair tokens to fit in an index, and then the console says so: such a
	// dataset matches any two of its values on a line.
	Linked bool `json:"linked"`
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

	// The header line is read on its own first, to learn the delimiter, and
	// handed back to the CSV reader ahead of the rest -- one line held, never
	// the file.
	buffered := bufio.NewReader(io.LimitReader(body, MaxUploadBytes))
	first, err := buffered.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Summary{}, ErrNoHeader
	}
	// Excel's "CSV UTF-8" starts with a byte-order mark, which would otherwise
	// be read as part of the first column's name.
	first = strings.TrimPrefix(first, "\ufeff")

	reader := csv.NewReader(io.MultiReader(strings.NewReader(first), buffered))
	reader.Comma = detectDelimiter(first)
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
	if cell, ok := headerLooksLikeData(fields); ok {
		return Summary{}, fmt.Errorf("%w (%q)", ErrHeaderLooksLikeData, cell)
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
	summary.Linked = index.Linked

	sealed, err := s.sealer.Seal(ctx, salt)
	if err != nil {
		return Summary{}, fmt.Errorf("dataset: seal salt: %w", err)
	}

	if _, err := s.db.PutDataset(ctx, store.Dataset{
		TenantID: tenantID, Name: name, Fields: fields,
		Records: index.Records, Bits: index.Bits, Hashes: index.Hashes,
		SaltSealed: sealed, CreatedBy: by, Linked: index.Linked,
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
			Linked:  d.Linked,
		})
	}
	return out, nil
}
