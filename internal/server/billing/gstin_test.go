package billing

import "testing"

func TestNormalizeGSTIN(t *testing.T) {
	ok := map[string]string{
		"":                  "",
		"  ":                "",
		"27AAPFU0939F1ZV":   "27AAPFU0939F1ZV",
		" 27aapfu0939f1zv ": "27AAPFU0939F1ZV",
		"29AAGCB7383J1Z4":   "29AAGCB7383J1Z4",
	}
	for in, want := range ok {
		got, err := NormalizeGSTIN(in)
		if err != nil || got != want {
			t.Errorf("NormalizeGSTIN(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := map[string]error{
		"QA-TEST":         ErrGSTINFormat,
		"27AAPFU0939F1Z":  ErrGSTINFormat,
		"AAAPFU0939F1ZVX": ErrGSTINFormat,
		"27AAPFU0939F1Z-": ErrGSTINFormat,
		"27AAPFU0939F1ZW": ErrGSTINChecksum,
		"27AAPFU0939F2ZV": ErrGSTINChecksum,
	}
	for in, want := range bad {
		if _, err := NormalizeGSTIN(in); err != want {
			t.Errorf("NormalizeGSTIN(%q) error = %v; want %v", in, err, want)
		}
	}
}
