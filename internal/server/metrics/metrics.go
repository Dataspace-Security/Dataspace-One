// Package metrics is the control plane's Prometheus surface.
//
// # Why hand-rolled
//
// The exposition format is a few lines of text and this repository's direct
// dependency list is eight modules. prometheus/client_golang brings protobuf,
// procfs and a dozen more for a feature whose entire wire contract is
// `name{label="value"} 123\n`. The same reasoning that put CSV in the Compliance
// Center and kept PDF out.
//
// # The rule that shapes everything here: no tenant in a label
//
// A multi-tenant control plane that exports `requests_total{tenant="..."}` has
// two problems and the smaller one is cardinality. The larger one is that
// /metrics is scraped by an infrastructure team, and every series name would
// then carry the customer list -- who they are, when they joined, how much they
// use it. Per-tenant numbers belong in the product, behind authentication, which
// is where the Compliance Center and the dashboard already put them.
//
// So the registry refuses a label called "tenant", and refuses any label value
// that looks like a UUID. That is enforced rather than documented, because the
// person who adds the label in a hurry is not reading this comment.
//
// # Route labels are patterns
//
// `/api/v1/devices/{id}`, never `/api/v1/devices/01a0...`. Go's ServeMux reports
// the pattern it matched, so this costs nothing and is the difference between
// four series and one per device.
package metrics

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Kind distinguishes the three exported shapes.
type Kind string

const (
	KindCounter   Kind = "counter"
	KindGauge     Kind = "gauge"
	KindHistogram Kind = "histogram"
)

// uuidish matches anything shaped like an id. Label values are checked against
// it because a tenant, device or event id in a label is both a cardinality
// explosion and a disclosure.
var uuidish = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// forbiddenLabels are names that cannot be right on a deployment-wide metric.
var forbiddenLabels = map[string]bool{
	"tenant": true, "tenant_id": true, "device": true, "device_id": true,
	"user": true, "user_id": true, "email": true, "actor": true,
}

// ErrForbiddenLabel is returned by Check, and panicked on in the setters.
//
// Panicking is deliberate. A metric with a tenant id in it is a disclosure, and
// the alternative -- returning an error from an instrumentation call nobody
// checks -- means it ships. This fires on the first request in any environment,
// including the developer's.
type ErrForbiddenLabel struct{ Label, Value, Why string }

func (e *ErrForbiddenLabel) Error() string {
	return fmt.Sprintf("metrics: label %q=%q is not allowed: %s", e.Label, e.Value, e.Why)
}

// Registry holds every metric this process exports.
type Registry struct {
	mu     sync.RWMutex
	series map[string]*metric
	order  []string
}

type metric struct {
	name    string
	kind    Kind
	help    string
	buckets []float64
	// values is keyed by the rendered label set, so a series appears on first
	// use rather than needing declaration.
	values map[string]*series
	keys   []string
}

type series struct {
	labels  map[string]string
	value   float64
	counts  []uint64 // histogram bucket counts, cumulative at render time
	sum     float64
	total   uint64
	valueMu sync.Mutex
}

func New() *Registry {
	return &Registry{series: map[string]*metric{}}
}

// Counter adds to a monotonic total.
func (r *Registry) Counter(name, help string, labels map[string]string, delta float64) {
	if r == nil {
		return
	}
	s := r.seriesFor(name, KindCounter, help, nil, labels)
	s.valueMu.Lock()
	s.value += delta
	s.valueMu.Unlock()
}

// Gauge sets a value that can go up or down.
func (r *Registry) Gauge(name, help string, labels map[string]string, value float64) {
	if r == nil {
		return
	}
	s := r.seriesFor(name, KindGauge, help, nil, labels)
	s.valueMu.Lock()
	s.value = value
	s.valueMu.Unlock()
}

// DefaultBuckets covers a control plane's request latencies: a fast local query
// through to something an operator would call broken.
var DefaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Observe records one measurement in a histogram.
func (r *Registry) Observe(name, help string, labels map[string]string, v float64) {
	if r == nil {
		return
	}
	s := r.seriesFor(name, KindHistogram, help, DefaultBuckets, labels)
	s.valueMu.Lock()
	// Only the band the value falls into. Render accumulates these into the
	// cumulative counts the format requires; incrementing every bucket at or
	// above the value here as well would double-count, which is not obvious in
	// the output -- it produces buckets larger than the total, and a quantile
	// chart that looks plausible and is wrong everywhere.
	for i, b := range DefaultBuckets {
		if v <= b {
			s.counts[i]++
			break
		}
	}
	s.sum += v
	s.total++
	s.valueMu.Unlock()
}

// Check reports whether a label set is exportable, without recording anything.
// The setters use it and panic; callers that want to ask first can use this.
func Check(labels map[string]string) error {
	for k, v := range labels {
		if forbiddenLabels[k] {
			return &ErrForbiddenLabel{Label: k, Value: v,
				Why: "per-tenant and per-principal numbers belong in the product, " +
					"not in a surface the infrastructure team scrapes"}
		}
		if uuidish.MatchString(v) {
			return &ErrForbiddenLabel{Label: k, Value: v,
				Why: "an id in a label is one series per row; use the route pattern " +
					"or a bounded category instead"}
		}
	}
	return nil
}

func (r *Registry) seriesFor(name string, kind Kind, help string, buckets []float64, labels map[string]string) *series {
	if err := Check(labels); err != nil {
		panic(err)
	}
	key := renderLabels(labels)

	r.mu.RLock()
	m, ok := r.series[name]
	if ok {
		if s, ok := m.values[key]; ok {
			r.mu.RUnlock()
			return s
		}
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok = r.series[name]
	if !ok {
		m = &metric{name: name, kind: kind, help: help, buckets: buckets,
			values: map[string]*series{}}
		r.series[name] = m
		r.order = append(r.order, name)
	}
	if s, ok := m.values[key]; ok {
		return s
	}
	s := &series{labels: cloneLabels(labels)}
	if kind == KindHistogram {
		s.counts = make([]uint64, len(buckets))
	}
	m.values[key] = s
	m.keys = append(m.keys, key)
	return s
}

// Render writes the exposition format.
//
// Sorted, so that two scrapes of an unchanged process produce identical bytes.
// That makes a diff in a test meaningful and makes the output readable by a
// person, which is most of what anyone does with /metrics during an incident.
func (r *Registry) Render() string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := append([]string(nil), r.order...)
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		m := r.series[name]
		fmt.Fprintf(&b, "# HELP %s %s\n", name, m.help)
		fmt.Fprintf(&b, "# TYPE %s %s\n", name, m.kind)

		keys := append([]string(nil), m.keys...)
		sort.Strings(keys)
		for _, key := range keys {
			s := m.values[key]
			s.valueMu.Lock()
			switch m.kind {
			case KindHistogram:
				cumulative := uint64(0)
				for i, bound := range m.buckets {
					cumulative += s.counts[i]
					fmt.Fprintf(&b, "%s_bucket%s %d\n", name,
						withLabel(key, "le", formatFloat(bound)), cumulative)
				}
				fmt.Fprintf(&b, "%s_bucket%s %d\n", name,
					withLabel(key, "le", "+Inf"), s.total)
				fmt.Fprintf(&b, "%s_sum%s %s\n", name, key, formatFloat(s.sum))
				fmt.Fprintf(&b, "%s_count%s %d\n", name, key, s.total)
			default:
				fmt.Fprintf(&b, "%s%s %s\n", name, key, formatFloat(s.value))
			}
			s.valueMu.Unlock()
		}
	}
	return b.String()
}

func cloneLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// renderLabels produces the `{a="1",b="2"}` suffix, sorted so that the same set
// always yields the same series key.
func renderLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		// %s with our own escaping, not %q. Go quoting also escapes every
		// non-ASCII byte as \x.., which the exposition format does not want and
		// which would mangle any label carrying UTF-8.
		fmt.Fprintf(&b, `%s="%s"`, k, escapeValue(labels[k]))
	}
	b.WriteByte('}')
	return b.String()
}

// withLabel inserts one more label into an already-rendered set, for `le`.
func withLabel(rendered, name, value string) string {
	pair := fmt.Sprintf(`%s="%s"`, name, escapeValue(value))
	if rendered == "" {
		return "{" + pair + "}"
	}
	return rendered[:len(rendered)-1] + "," + pair + "}"
}

// escapeValue handles the three characters the format reserves. Label values
// here are route patterns and short categories, but a proxy can put anything in
// a method, and a malformed scrape breaks every metric in the response, not just
// the offending line.
func escapeValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return strings.ReplaceAll(v, "\n", `\n`)
}

func formatFloat(f float64) string {
	return strconv.FormatFloat(f, 'g', -1, 64)
}
