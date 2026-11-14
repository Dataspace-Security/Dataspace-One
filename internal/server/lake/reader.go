package lake

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/google/uuid"
)

// Hard limits on one Query. They exist because the scanner reads objects
// linearly: an unbounded range or page is an unbounded amount of object-store
// traffic and memory on behalf of one HTTP request.
const (
	MaxRange     = 31 * 24 * time.Hour
	MaxLimit     = 10000
	DefaultLimit = 1000
	// maxLine bounds one NDJSON line. Records are a few KB; 4 MiB is generous
	// headroom that still stops a corrupt object from allocating without bound.
	maxLine = 4 << 20
)

var (
	ErrRangeTooLarge = errors.New("lake: time range exceeds 31 days")
	ErrBadRange      = errors.New("lake: 'to' must be after 'from'")
	ErrLimitTooLarge = errors.New("lake: limit exceeds 10000")
	ErrBadCursor     = errors.New("lake: invalid cursor")
)

// Query selects records for one tenant. The tenant is NOT a field here: it is
// a separate argument of Source.Query so a caller cannot forget it and a
// query-string parameter has nowhere to land.
type Query struct {
	// From is inclusive, To exclusive, both compared against occurred_at.
	From, To time.Time
	// Limit is the page size: 0 means DefaultLimit, above MaxLimit is refused.
	Limit int
	// Cursor is the NextCursor of the previous page, "" for the first.
	Cursor string

	// Optional exact-match filters; empty (or uuid.Nil) means any.
	Channel  string
	Verdict  string
	DeviceID uuid.UUID
}

// Source is THE search-engine seam.
//
// Anything that can answer "this tenant's records in this window, filtered,
// paged" satisfies it. An OpenSearch or ClickHouse implementation would index
// the same Record schema on ingest and implement Query against its own engine;
// the API and export handlers depend only on this interface and would not
// change. None is wired and no such dependency is shipped: ObjectScanner below
// is the only implementation, and it is a bounded linear scan, not an index.
//
// Query calls emit once per matching record in occurred-bucket order and
// returns the cursor of the next page ("" when the result is complete). An
// error from emit aborts the query and is returned unchanged.
//
// Implementations MUST return only records whose TenantID equals tenant.
type Source interface {
	Query(ctx context.Context, tenant uuid.UUID, q Query, emit func(Record) error) (next string, err error)
}

// ObjectScanner implements Source over the object store.
type ObjectScanner struct {
	store objstore.Store
}

// NewObjectScanner reads lake objects from store.
func NewObjectScanner(store objstore.Store) *ObjectScanner {
	return &ObjectScanner{store: store}
}

var _ Source = (*ObjectScanner)(nil)

// Validate checks a query's bounds and returns the effective limit.
func (q Query) Validate() (limit int, err error) {
	if !q.To.After(q.From) {
		return 0, ErrBadRange
	}
	if q.To.Sub(q.From) > MaxRange {
		return 0, ErrRangeTooLarge
	}
	switch {
	case q.Limit < 0:
		return 0, fmt.Errorf("lake: limit must not be negative")
	case q.Limit == 0:
		return DefaultLimit, nil
	case q.Limit > MaxLimit:
		return 0, ErrLimitTooLarge
	}
	return q.Limit, nil
}

// cursor is the position of the first unread record: an object key and a
// zero-based line within it. Keys sort chronologically, so a cursor is also a
// position in the scan order.
type cursor struct {
	key  string
	line int
}

func encodeCursor(c cursor) string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.key + "\n" + strconv.Itoa(c.line)))
}

// decodeCursor refuses any cursor whose key is not inside this tenant's prefix,
// so a cursor minted for (or forged to name) another tenant's object is an
// error rather than a read. A key the store itself would refuse (a ".."
// segment, an absolute path) is refused here too, so a forged cursor is the
// caller's 400 rather than a store read that 500s on its way through.
func decodeCursor(tenant uuid.UUID, s string) (cursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return cursor{}, ErrBadCursor
	}
	key, lineStr, ok := strings.Cut(string(raw), "\n")
	if !ok || !strings.HasPrefix(key, TenantPrefix(tenant)) {
		return cursor{}, ErrBadCursor
	}
	if err := objstore.ValidateKey(key); err != nil {
		return cursor{}, ErrBadCursor
	}
	line, err := strconv.Atoi(lineStr)
	if err != nil || line < 0 {
		return cursor{}, ErrBadCursor
	}
	return cursor{key: key, line: line}, nil
}

// errStop ends a scan once the page is full and the next record is known.
var errStop = errors.New("lake: page full")

// Query implements Source.
func (o *ObjectScanner) Query(ctx context.Context, tenant uuid.UUID, q Query, emit func(Record) error) (string, error) {
	limit, err := q.Validate()
	if err != nil {
		return "", err
	}
	var resume *cursor
	if q.Cursor != "" {
		c, err := decodeCursor(tenant, q.Cursor)
		if err != nil {
			return "", err
		}
		resume = &c
	}

	from, to := q.From.UTC(), q.To.UTC()
	emitted := 0
	var next string

	// One listing per UTC hour overlapping [from, to): the hour prefix is what
	// keeps a one-hour query from listing a month of objects.
	for h := hourOf(from); h.Before(to); h = h.Add(time.Hour) {
		keys, err := o.listHour(ctx, tenant, h)
		if err != nil {
			return "", err
		}
		for _, key := range keys {
			if resume != nil && key < resume.key {
				continue
			}
			startLine := 0
			if resume != nil && key == resume.key {
				startLine = resume.line
			}

			err := o.scanObject(ctx, tenant, key, startLine, func(line int, rec Record) error {
				if rec.OccurredAt.Before(from) || !rec.OccurredAt.Before(to) {
					return nil
				}
				if q.Channel != "" && rec.Channel != q.Channel {
					return nil
				}
				if q.Verdict != "" && rec.Verdict != q.Verdict {
					return nil
				}
				if q.DeviceID != uuid.Nil && rec.DeviceID != q.DeviceID {
					return nil
				}
				if emitted == limit {
					// The page is full and this record is the first of the
					// next one: remember where, and stop.
					next = encodeCursor(cursor{key: key, line: line})
					return errStop
				}
				if err := emit(rec); err != nil {
					return err
				}
				emitted++
				return nil
			})
			if errors.Is(err, errStop) {
				return next, nil
			}
			if err != nil {
				return "", err
			}
		}
	}
	return "", nil
}

// listHour returns the object keys of one tenant-hour in scan order.
func (o *ObjectScanner) listHour(ctx context.Context, tenant uuid.UUID, hour time.Time) ([]string, error) {
	prefix := HourPrefix(tenant, hour)
	var keys []string
	token := ""
	for {
		res, err := o.store.List(ctx, prefix, objstore.ListOptions{Token: token, Limit: 1000})
		if err != nil {
			return nil, fmt.Errorf("lake: list %s: %w", prefix, err)
		}
		for _, obj := range res.Objects {
			// A backend should never return a key outside the prefix; if one
			// does, it is not this tenant's and is not read.
			if strings.HasPrefix(obj.Key, prefix) {
				keys = append(keys, obj.Key)
			}
		}
		if res.NextToken == "" {
			break
		}
		token = res.NextToken
	}
	sort.Strings(keys)
	return keys, nil
}

// scanObject streams one object, calling fn for each record at or after
// startLine whose tenant_id matches. Records of any other tenant are dropped
// here, whatever the key said: the key layout is the first line of defence and
// this is the second.
func (o *ObjectScanner) scanObject(ctx context.Context, tenant uuid.UUID, key string, startLine int, fn func(line int, rec Record) error) error {
	rc, _, err := o.store.Get(ctx, key)
	if errors.Is(err, objstore.ErrNotFound) {
		// Swept between the listing and the read.
		return nil
	}
	if err != nil {
		return fmt.Errorf("lake: read %s: %w", key, err)
	}
	defer rc.Close()

	zr, err := gzip.NewReader(rc)
	if err != nil {
		return fmt.Errorf("lake: %s is not valid gzip: %w", key, err)
	}
	defer zr.Close()

	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	line := -1
	for sc.Scan() {
		line++
		if line < startLine {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		raw := sc.Bytes()
		if len(raw) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("lake: %s line %d: %w", key, line, err)
		}
		if rec.TenantID != tenant {
			continue
		}
		if err := fn(line, rec); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("lake: read %s: %w", key, err)
	}
	return nil
}
