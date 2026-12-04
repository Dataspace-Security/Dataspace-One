package printstamp_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/printstamp"
)

// Drift between the C header and Go constants is how a signed DLL and an
// agent stop talking after a rename. Fail the suite when they diverge.
func TestPipeNameMatchesHeader(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	header := filepath.Join(filepath.Dir(file), "..", "..", "..", "deploy", "shims", "windows", "printstamp", "dssone_printstamp.h")
	raw, err := os.ReadFile(header)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`#define\s+DSSONE_PRINTSTAMP_PIPE\s+L"([^"]+)"`)
	m := re.FindSubmatch(raw)
	if m == nil {
		t.Fatal("DSSONE_PRINTSTAMP_PIPE not found in header")
	}
	// C wide string uses doubled backslashes; Go pipe name uses single.
	want := printstamp.PipeName
	got := string(m[1])
	// L"\\\\.\\pipe\\..." in the header is \\.\pipe\... as a C string.
	normalized := regexp.MustCompile(`\\\\`).ReplaceAllString(got, `\`)
	if normalized != want {
		t.Fatalf("header pipe %q (as %q) != Go %q", got, normalized, want)
	}
	reV := regexp.MustCompile(`#define\s+DSSONE_PRINTSTAMP_ACK_VERSION\s+(\d+)`)
	mv := reV.FindSubmatch(raw)
	if mv == nil || string(mv[1]) != "1" {
		t.Fatalf("ACK version drift: %q want 1", mv)
	}
	if printstamp.AckVersion != 1 {
		t.Fatalf("Go AckVersion = %d", printstamp.AckVersion)
	}
}
