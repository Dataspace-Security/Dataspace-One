package decision

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"

	"github.com/dataspace-security/dssone/internal/policy"
)

// cacheKey is everything that determines a verdict.
//
// Four-layer cache architecture (ENTERPRISE_DLP_OCR_DAR.md §3.3):
//
//   Layer 1 - Extracted Content:  file_sha256 + extractor_version + extractor_config
//   Layer 2 - OCR Result:         content_hash + ocr_engine + model_version + language + config
//   Layer 3 - Classification:     content_hash + classifier_ruleset_version
//   Layer 4 - Policy Decision:    content_hash + policy_version + action_context + destination + identity/device_context
//
// The verdict cache key combines layers 2-4 into a single entry so that a
// change in any layer produces a cache miss and a fresh decision. Layer 1
// is handled upstream by the extract package (its own cache keyed on the raw
// file hash plus extractor version), so this key starts from the content hash
// that layer 1 would produce.
type cacheKey struct {
	// hash is the content hash from layer 1 (extracted text hash or OCR output
	// hash), uniquely identifying the inspected content.
	hash string
	// context is policy.Input.CacheFingerprint -- the full situation fingerprint
	// covering operation, destination, identity, device, and policy context.
	context string
	// bundleVersion is the policy bundle version. A bundle change invalidates
	// all cached decisions.
	bundleVersion int64
	// overrides combines epoch values for time-boxed overrides, expiring rules,
	// and single-use grants. Any lapse here must produce a miss.
	overrides string
	// ocrEngine is layer 2: which OCR engine was used. Empty when no OCR ran.
	ocrEngine string
	// ocrModelVersion is layer 2: the model or data-pack version the engine used.
	ocrModelVersion string
	// ocrLanguages are layer 2: the BCP-47 language codes passed to the engine.
	ocrLanguages string
	// classifierRulesetVersion is layer 3: the detection/classification rules
	// version. Changing the ruleset changes every decision.
	classifierRulesetVersion string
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

// hashKeyForContent builds a stable, compact cache key string from the
// content hash plus the layer-2 (OCR) and layer-3 (classifier) inputs.
// Large inputs are hashed so the key stays small in the LRU.
func hashKeyForContent(contentHash, contentPackHash, ocrEngine string) string {
	var b strings.Builder
	if contentHash != "" {
		b.WriteString(contentHash)
		b.WriteByte('|')
	}
	if contentPackHash != "" {
		if len(contentPackHash) > 64 {
			h := sha256.Sum256([]byte(contentPackHash))
			b.WriteString("cp:")
			b.WriteString(hex.EncodeToString(h[:]))
			b.WriteByte('|')
		} else {
			b.WriteString("cp:")
			b.WriteString(contentPackHash)
			b.WriteByte('|')
		}
	}
	if ocrEngine != "" {
		b.WriteString("ocr:")
		b.WriteString(ocrEngine)
	}
	return b.String()
}
