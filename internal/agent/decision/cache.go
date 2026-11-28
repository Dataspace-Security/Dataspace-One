package decision

import (
	"container/list"
	"sync"

	"github.com/dataspace-security/dssone/internal/policy"
)

// cacheKey is everything that determines a verdict.
//
// Three parts, and each is there because leaving it out serves a wrong answer:
//
//   - hash is the content that was inspected.
//   - context is policy.Input.CacheFingerprint -- the situation the content was
//     seen in. It is derived from the same Input the evaluator receives rather
//     than assembled here, because assembling it here is what produced the bug
//     this field replaces: the key carried destination *kind* but not *domain*,
//     so an upload to personal webmail inherited the verdict of an upload of the
//     same file to the corporate tenant.
//   - bundleVersion is part of the key rather than a reason to flush: a policy
//     update must not be able to serve a stale verdict, and including the
//     version makes that structural instead of depending on an invalidation
//     call happening.
//   - overrides is policy.Bundle.OverrideEpoch: which time-boxed overrides
//     were in force for this user and device. An override lapses on the
//     endpoint's clock without the bundle changing, and a verdict decided
//     under it must not be served once it has.
type cacheKey struct {
	hash          string
	context       string
	bundleVersion int64
	overrides     string
}

// verdictCache is a bounded LRU over recent decisions.
//
// The same file gets touched repeatedly on a live endpoint -- an editor writing,
// a sync client re-reading, a backup walking the tree -- and re-inspecting
// megabytes each time is the difference between an agent nobody notices and one
// that gets uninstalled for being slow.
type verdictCache struct {
	mu      sync.Mutex
	max     int
	entries map[cacheKey]*list.Element
	order   *list.List // most recently used at the front
}

type cacheEntry struct {
	key     cacheKey
	verdict policy.Decision
}

func newVerdictCache(max int) *verdictCache {
	if max <= 0 {
		max = 1024
	}
	return &verdictCache{
		max:     max,
		entries: make(map[cacheKey]*list.Element, max),
		order:   list.New(),
	}
}

func (c *verdictCache) get(key cacheKey) (policy.Decision, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[key]
	if !ok {
		return policy.Decision{}, false
	}
	c.order.MoveToFront(el)
	return el.Value.(*cacheEntry).verdict, true
}

func (c *verdictCache) put(key cacheKey, verdict policy.Decision) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.entries[key]; ok {
		el.Value.(*cacheEntry).verdict = verdict
		c.order.MoveToFront(el)
		return
	}

	c.entries[key] = c.order.PushFront(&cacheEntry{key: key, verdict: verdict})

	for c.order.Len() > c.max {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*cacheEntry).key)
	}
}

func (c *verdictCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
