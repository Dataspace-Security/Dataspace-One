// Package namepage follows a paged name list -- vector indexes, cloud
// locations, registry repositories, pod images -- to the end, within bounds.
//
// The connectors it serves read one fixed path on a host the workspace named.
// Paging must not widen that: the next page is the same path with a cursor
// parameter, never a URL the remote side supplies, and the walk stops at
// MaxNames, at MaxPages, or when the remote repeats a cursor.
package namepage

import (
	"context"
	"errors"
	"strings"
)

// MaxNames bounds what one read keeps. The lists are names (an index, a
// location, an image), each a row in the console; ten thousand is far past
// any workspace's and still a small table.
const MaxNames = 10000

// PageSize is the page size every connector asks for.
const PageSize = 100

// MaxPages bounds the requests one read makes. More than MaxNames/PageSize
// because a page of duplicates or blanks adds nothing.
const MaxPages = 2 * MaxNames / PageSize

// MaxCursor is the longest cursor passed back. A Kubernetes continue token
// is a few hundred characters.
const MaxCursor = 2048

// ErrLoop is a remote that keeps answering with the same cursor.
var ErrLoop = errors.New("the list kept returning the same page")

// CleanCursor reports whether a cursor the remote returned may be sent back:
// non-empty, bounded, printable, no whitespace.
func CleanCursor(c string) bool {
	if c == "" || len(c) > MaxCursor {
		return false
	}
	for _, r := range c {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// Fetch reads one page: cursor is "" for the first. It returns the page's
// names and the cursor for the next page, "" at the end.
type Fetch func(ctx context.Context, cursor string) (names []string, next string, err error)

// Collect walks the pages. Names are trimmed, deduplicated, and dropped when
// blank, longer than 200 characters, or holding a newline or NUL. A failure on
// any page fails the read: a partial list stored as the whole one would make
// the rest look deleted.
func Collect(ctx context.Context, fetch Fetch) ([]string, error) {
	seen := map[string]struct{}{}
	out := []string{}
	cursors := map[string]struct{}{}
	cursor := ""
	for page := 0; page < MaxPages; page++ {
		names, next, err := fetch(ctx, cursor)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			n = strings.TrimSpace(n)
			if n == "" || len(n) > 200 || strings.ContainsAny(n, "\r\n\x00") {
				continue
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
			if len(out) == MaxNames {
				return out, nil
			}
		}
		if next == "" {
			return out, nil
		}
		if !CleanCursor(next) {
			return nil, errors.New("the list returned an unusable next-page cursor")
		}
		if _, ok := cursors[next]; ok {
			return nil, ErrLoop
		}
		cursors[next] = struct{}{}
		cursor = next
	}
	return out, nil
}
