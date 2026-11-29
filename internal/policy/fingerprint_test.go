package policy

// Internal test: it reads the unexported field lists that record how each of
// Input's fields is classified.

import (
	"reflect"
	"testing"
	"time"
)

// TestEveryInputFieldIsClassified is the guard that makes the cache-key bug
// unrepeatable.
//
// The original defect was not a wrong line of code; it was a list of fields
// somewhere else that stopped matching this struct and said nothing. Adding a
// matchable field to Input and forgetting the cache is the same mistake, and it
// fails loudly here instead of silently serving one situation's verdict to
// another.
func TestEveryInputFieldIsClassified(t *testing.T) {
	classified := map[string]bool{}
	for _, name := range fingerprintedFields {
		classified[name] = true
	}
	for _, name := range contentDerivedFields {
		if classified[name] {
			t.Errorf("%s is listed as both fingerprinted and content-derived", name)
		}
		classified[name] = true
	}
	for _, name := range bundleDerivedFields {
		if classified[name] {
			t.Errorf("%s is listed twice", name)
		}
		classified[name] = true
	}

	typ := reflect.TypeOf(Input{})
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if !classified[name] {
			t.Errorf("Input.%s is not classified: add it to fingerprintedFields if a "+
				"policy can match on it, or to contentDerivedFields if it is determined "+
				"by the bytes being inspected. Getting this wrong lets the decision cache "+
				"serve one situation's verdict to another.", name)
		}
		delete(classified, name)
	}
	for name := range classified {
		t.Errorf("%q is classified but is not a field of Input", name)
	}
}

// TestEveryFingerprintedFieldChangesTheFingerprint is the behavioural half. A
// field can be named in the list and still not written to the hash; this
// notices.
func TestEveryFingerprintedFieldChangesTheFingerprint(t *testing.T) {
	base := Input{}
	baseline := base.CacheFingerprint()

	cases := []struct {
		field  string
		mutate func(*Input)
	}{
		{"Channel", func(in *Input) { in.Channel = USB }},
		{"Operation", func(in *Input) { in.Operation = "read" }},
		{"User", func(in *Input) { in.User = "priya@bank.example" }},
		{"Groups", func(in *Input) { in.Groups = []string{"payments"} }},
		{"Department", func(in *Input) { in.Department = "retail" }},
		{"DeviceID", func(in *Input) { in.DeviceID = "dev-9" }},
		{"DeviceTags", func(in *Input) { in.DeviceTags = []string{"pilot"} }},
		{"OS", func(in *Input) { in.OS = "windows" }},
		{"Destination", func(in *Input) { in.Destination.Kind = "removable" }},
		{"Destination", func(in *Input) { in.Destination.Domain = "mail.personal.example" }},
		{"Destination", func(in *Input) { in.Destination.USBVID = "0781" }},
		{"Destination", func(in *Input) { in.Destination.USBPID = "5583" }},
		{"Destination", func(in *Input) { in.Destination.Serial = "4C530001" }},
		{"Destination", func(in *Input) { in.Destination.Recipients = []string{"partner.example"} }},
		{"Process", func(in *Input) { in.Process = "chrome.exe" }},
		{"Publisher", func(in *Input) { in.Publisher = "Acme Ltd" }},
		{"Signed", func(in *Input) { in.Signed = ptr(true) }},
		// The third state gets its own entry. The baseline is nil -- nobody
		// checked -- so this asserts that "checked, and unsigned" is a distinct
		// key from it, which is the pair a plain bool could not tell apart.
		{"Signed", func(in *Input) { in.Signed = ptr(false) }},
	}

	seen := map[string]string{baseline: "the zero value"}
	for _, c := range cases {
		in := base
		c.mutate(&in)
		got := in.CacheFingerprint()

		if got == baseline {
			t.Errorf("changing %s did not change the fingerprint; a policy matching on "+
				"it would be handed another situation's cached verdict", c.field)
		}
		if prev, dup := seen[got]; dup {
			t.Errorf("changing %s produced the same fingerprint as %s", c.field, prev)
		}
		seen[got] = c.field
	}
}

// The fields deliberately left out must genuinely not move the fingerprint,
// or the cache stops working rather than stops being correct.
func TestContentAndTimeDoNotChangeTheFingerprint(t *testing.T) {
	base := Input{Channel: USB, User: "samiran@bank.example"}
	want := base.CacheFingerprint()

	variants := []struct {
		field  string
		mutate func(*Input)
	}{
		{"At", func(in *Input) { in.At = time.Now() }},
		{"Label", func(in *Input) { in.Label = "RESTRICTED" }},
		{"LabelRank", func(in *Input) { in.LabelRank = 4 }},
		{"Counts", func(in *Input) { in.Counts = map[string]int{"aadhaar": 3} }},
		{"Confidence", func(in *Input) { in.Confidence = map[string]float64{"aadhaar": 0.9} }},
		{"Datasets", func(in *Input) { in.Datasets = map[string]DatasetHit{"customers": {Records: 2}} }},
	}
	for _, v := range variants {
		in := base
		v.mutate(&in)
		if got := in.CacheFingerprint(); got != want {
			t.Errorf("%s changed the fingerprint; it is already covered by the content "+
				"hash the caller combines with this, so including it only costs cache hits",
				v.field)
		}
	}
}

// Length prefixing is what stops two different field sequences colliding.
//
// Process and Publisher are used because CacheFingerprint writes them one after
// the other with nothing in between. Picking a pair with an intervening write --
// User and Department, which have Groups' element count between them -- makes
// this test pass with the length prefixes removed, because that count
// accidentally acts as a separator. It did, and this is the second version.
func TestAdjacentFieldsCannotBeConfused(t *testing.T) {
	a := Input{Process: "chrome.ex", Publisher: "e Corp"}
	b := Input{Process: "chrome.", Publisher: "exe Corp"}
	if a.CacheFingerprint() == b.CacheFingerprint() {
		t.Fatal("two different inputs share a fingerprint; field values are running " +
			"together, so one situation's verdict can be served to another")
	}
}

// ptr is the usual one-liner for a tri-state field's second and third states.
func ptr[T any](v T) *T { return &v }
