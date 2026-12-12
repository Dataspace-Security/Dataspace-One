package activity

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// Reading the archive back for the console: one UTC day at a time, for one
// device or the whole tenant, straight from object storage. This is the
// interim search path the design allows for (docs/design/ACTIVITY_LOG.md
// §4): a ClickHouse index over the same archive replaces it when a tenant's
// volume needs one, behind the same Query contract.

// Bounds on one query. A day of one device is a handful of objects; a day of
// a whole fleet can be many, and a query that would read past these stops and
// says so (Page.Truncated) rather than holding the console request open.
const (
	MaxQueryObjects = 2000
	MaxQueryRecords = 200_000
	// maxObjectBytes bounds one decompressed object.
	maxObjectBytes = 64 << 20
	// DefaultLimit and MaxLimit bound one page.
	DefaultLimit = 100
	MaxLimit     = 500
)

// Filters a reader accepts.
const (
	ShowAll     = ""
	ShowFlagged = "flagged" // matched a detector, dataset or fingerprint, or became an event
	ShowClean   = "clean"   // none of those
)

// MaxRangeDays bounds a query that spans days.
const MaxRangeDays = 31

// Query selects a UTC day, or a run of days, of a tenant's activity.
type Query struct {
	Day time.Time
	// To is the last UTC day of the range, inclusive; the zero value means
	// Day alone. At most MaxRangeDays days.
	To time.Time
	// Device limits the query to one device; uuid.Nil is every device.
	Device  uuid.UUID
	Channel string
	Verdict string
	Show    string // ShowAll, ShowFlagged or ShowClean
	// Search is a case-insensitive substring of the path, user, process,
	// destination or a matched detector.
	Search string
	Offset int
	Limit  int
}

// Page is one page of a query's records, newest first.
type Page struct {
	Records []protocol.Activity `json:"records"`
	// Total is how many records matched (of those read, when Truncated).
	Total int `json:"total"`
	// NextOffset is the Offset of the next page, 0 on the last.
	NextOffset int `json:"next_offset,omitempty"`
	// Truncated is set when the day held more than one query reads: the
	// records shown are from the objects read, which is not all of them.
	Truncated bool `json:"truncated,omitempty"`
}

// Reader reads the archive.
type Reader struct {
	store      objstore.Store
	maxObjects int
	maxRecords int
}

// NewReader builds a reader over st.
func NewReader(st objstore.Store) *Reader {
	return &Reader{store: st, maxObjects: MaxQueryObjects, maxRecords: MaxQueryRecords}
}

// ErrBadQuery wraps a query the caller should correct.
var ErrBadQuery = errors.New("activity: bad query")

// Query returns one page of q for tenant.
func (r *Reader) Query(ctx context.Context, tenant uuid.UUID, q Query) (Page, error) {
	if q.Day.IsZero() {
		return Page{}, fmt.Errorf("%w: a day is required", ErrBadQuery)
	}
	switch q.Show {
	case ShowAll, ShowFlagged, ShowClean:
	default:
		return Page{}, fmt.Errorf("%w: show must be flagged or clean", ErrBadQuery)
	}
	if q.Offset < 0 {
		return Page{}, fmt.Errorf("%w: offset must not be negative", ErrBadQuery)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}

	last := q.Day
	if !q.To.IsZero() {
		last = q.To
	}
	if last.Before(q.Day) {
		return Page{}, fmt.Errorf("%w: the range ends before it starts", ErrBadQuery)
	}
	if last.Sub(q.Day) >= MaxRangeDays*24*time.Hour {
		return Page{}, fmt.Errorf("%w: a range is at most %d days", ErrBadQuery, MaxRangeDays)
	}
	var keys []string
	truncated := false
	// Newest day first, so when the object cap stops the read it is the
	// oldest days that are cut, not today's.
	for d := last; !d.Before(q.Day); d = d.AddDate(0, 0, -1) {
		prefix := DayPrefix(tenant, d)
		if q.Device != uuid.Nil {
			prefix = DevicePrefix(tenant, q.Device, d)
		}
		dayKeys, cut, err := r.keys(ctx, prefix)
		if err != nil {
			return Page{}, err
		}
		for _, k := range dayKeys {
			if len(keys) >= r.maxObjects {
				cut = true
				break
			}
			keys = append(keys, k)
		}
		if cut {
			truncated = true
			break
		}
	}

	search := strings.ToLower(strings.TrimSpace(q.Search))
	seen := map[string]struct{}{}
	var matched []protocol.Activity
	read := 0
	for _, key := range keys {
		if read >= r.maxRecords {
			truncated = true
			break
		}
		err := r.each(ctx, key, func(a protocol.Activity) {
			read++
			if _, dup := seen[a.ActivityID]; dup {
				return
			}
			seen[a.ActivityID] = struct{}{}
			if keep(a, q, search) {
				matched = append(matched, a)
			}
		})
		if err != nil {
			return Page{}, err
		}
	}

	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if !a.OccurredAt.Equal(b.OccurredAt) {
			return a.OccurredAt.After(b.OccurredAt)
		}
		return a.ActivityID > b.ActivityID
	})
	page := Page{Total: len(matched), Truncated: truncated, Records: []protocol.Activity{}}
	if q.Offset < len(matched) {
		end := min(q.Offset+limit, len(matched))
		page.Records = matched[q.Offset:end]
		if end < len(matched) {
			page.NextOffset = end
		}
	}
	return page, nil
}

// keys lists every object under prefix, up to maxObjects.
func (r *Reader) keys(ctx context.Context, prefix string) ([]string, bool, error) {
	var keys []string
	token := ""
	for {
		res, err := r.store.List(ctx, prefix, objstore.ListOptions{Token: token})
		if err != nil {
			return nil, false, fmt.Errorf("activity: list %s: %w", prefix, err)
		}
		for _, o := range res.Objects {
			if !strings.HasSuffix(o.Key, ".ndjson.gz") {
				continue
			}
			if len(keys) >= r.maxObjects {
				return keys, true, nil
			}
			keys = append(keys, o.Key)
		}
		if res.NextToken == "" {
			return keys, false, nil
		}
		token = res.NextToken
	}
}

// each decodes one archive object. A missing object (swept between the
// listing and the read) is skipped.
func (r *Reader) each(ctx context.Context, key string, fn func(protocol.Activity)) error {
	rc, _, err := r.store.Get(ctx, key)
	if errors.Is(err, objstore.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("activity: read %s: %w", key, err)
	}
	defer rc.Close()
	zr, err := gzip.NewReader(rc)
	if err != nil {
		return fmt.Errorf("activity: read %s: %w", key, err)
	}
	defer zr.Close()
	sc := bufio.NewScanner(io.LimitReader(zr, maxObjectBytes))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var a protocol.Activity
		if json.Unmarshal(sc.Bytes(), &a) != nil || a.ActivityID == "" {
			continue
		}
		fn(a)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("activity: read %s: %w", key, err)
	}
	return nil
}

// Flagged reports whether an activity matched anything or became an event.
func Flagged(a protocol.Activity) bool {
	return len(a.Detectors) > 0 || len(a.Datasets) > 0 || len(a.Fingerprints) > 0 || a.EventID != ""
}

func keep(a protocol.Activity, q Query, search string) bool {
	if q.Channel != "" && a.Channel != q.Channel {
		return false
	}
	if q.Verdict != "" && a.Verdict != q.Verdict {
		return false
	}
	switch q.Show {
	case ShowFlagged:
		if !Flagged(a) {
			return false
		}
	case ShowClean:
		if Flagged(a) {
			return false
		}
	}
	if search == "" {
		return true
	}
	hay := []string{a.Object.Path, a.Actor.User, a.Actor.Process, a.Operation,
		a.Destination.Kind, a.Destination.Domain, a.Destination.Path, a.Destination.Account, a.Object.SHA256}
	for _, d := range a.Detectors {
		hay = append(hay, d.Detector)
	}
	for _, h := range hay {
		if h != "" && strings.Contains(strings.ToLower(h), search) {
			return true
		}
	}
	return false
}
