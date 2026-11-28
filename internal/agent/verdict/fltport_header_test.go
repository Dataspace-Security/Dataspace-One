package verdict

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestPortHeaderMatchesFltport keeps
// deploy/shims/windows/minifilter/dssone_port.h in lock-step with fltport.go,
// the way TestHeaderMatchesProtocol does for the DSVR header.
func TestPortHeaderMatchesFltport(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "shims", "windows", "minifilter", "dssone_port.h"))
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	src := string(raw)

	nums := map[string]uint64{}
	re := regexp.MustCompile(`(?m)^#define\s+((?:DSMF|DSSONE)_[A-Z0-9_]+)\s+(0[xX][0-9a-fA-F]+|[0-9]+)[uU]?\s*$`)
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		v, err := strconv.ParseUint(m[2], 0, 64)
		if err != nil {
			t.Fatalf("parse %s: %v", m[1], err)
		}
		nums[m[1]] = v
	}
	strs := map[string]string{}
	reStr := regexp.MustCompile(`(?m)^#define\s+(DSSONE_[A-Z_]+)\s+L"((?:[^"\\]|\\.)*)"\s*$`)
	for _, m := range reStr.FindAllStringSubmatch(src, -1) {
		strs[m[1]] = strings.ReplaceAll(m[2], `\\`, `\`)
	}

	wantNums := map[string]uint64{
		"DSMF_MAGIC":                         uint64(controlMagic),
		"DSMF_VERSION":                       uint64(controlVersion),
		"DSMF_CMD_STATS":                     uint64(controlCmdStats),
		"DSMF_REQUEST_BYTES":                 controlRequestBytes,
		"DSMF_STATS_BYTES":                   driverStatsBytes,
		"DSSONE_FILTER_MESSAGE_HEADER_BYTES": filterMessageHeaderBytes,
		"DSSONE_FILTER_REPLY_HEADER_BYTES":   filterReplyHeaderBytes,
	}
	for name, want := range wantNums {
		got, ok := nums[name]
		switch {
		case !ok:
			t.Errorf("dssone_port.h does not define %s", name)
		case got != want:
			t.Errorf("%s = %d in dssone_port.h, %d in fltport.go", name, got, want)
		}
	}
	for name, want := range map[string]string{
		"DSSONE_PORT_NAME":   FilterPortName,
		"DSSONE_DRIVER_NAME": FilterDriverName,
	} {
		if got := strs[name]; got != want {
			t.Errorf("%s = %q in dssone_port.h, %q in fltport.go", name, got, want)
		}
	}

	// The stats struct: header (8) plus one uint64 per DriverStats field.
	fields := regexp.MustCompile(`(?m)^\s*uint64_t\s+\w+;`).FindAllString(
		src[strings.Index(src, "typedef struct dsmf_stats"):], -1)
	if 8+8*len(fields) != driverStatsBytes {
		t.Errorf("dsmf_stats has %d uint64 fields (%d bytes), driverStatsBytes is %d",
			len(fields), 8+8*len(fields), driverStatsBytes)
	}
}
