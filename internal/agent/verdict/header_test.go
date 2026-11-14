package verdict

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestHeaderMatchesProtocol is the CI tripwire that keeps
// deploy/shims/include/dssone_verdict.h in lock-step with protocol.go.
func TestHeaderMatchesProtocol(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "shims", "include", "dssone_verdict.h"))
	if err != nil {
		t.Fatalf("read header: %v", err)
	}

	defs := map[string]uint64{}
	re := regexp.MustCompile(`(?m)^#define\s+(DSVR_[A-Z0-9_]+)\s+(0[xX][0-9a-fA-F]+|[0-9]+)[uU]?\s*$`)
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		v, err := strconv.ParseUint(strings.TrimSpace(m[2]), 0, 64)
		if err != nil {
			t.Fatalf("parse %s: %v", m[1], err)
		}
		defs[m[1]] = v
	}

	want := map[string]uint64{
		"DSVR_MAGIC":                uint64(Magic),
		"DSVR_VERSION":              uint64(Version),
		"DSVR_MAX_FRAME_BYTES":      uint64(MaxFrameBytes),
		"DSVR_REQUEST_HEADER_BYTES": uint64(requestHeaderBytes),
		"DSVR_RESPONSE_BYTES":       uint64(responseBytes),
		"DSVR_DECISION_ALLOW":       uint64(DecisionAllow),
		"DSVR_DECISION_DENY":        uint64(DecisionDeny),
		"DSVR_REASON_POLICY_ALLOW":  uint64(ReasonPolicyAllow),
		"DSVR_REASON_POLICY_DENY":   uint64(ReasonPolicyDeny),
		"DSVR_REASON_TIMEOUT":       uint64(ReasonTimeout),
		"DSVR_REASON_UNAVAILABLE":   uint64(ReasonUnavailable),
		"DSVR_REASON_SUPPRESSED":    uint64(ReasonSuppressed),
		"DSVR_REASON_FAIL_CLOSED":   uint64(ReasonFailClosed),
	}
	for name, w := range want {
		got, ok := defs[name]
		if !ok {
			t.Errorf("header does not define %s", name)
			continue
		}
		if got != w {
			t.Errorf("%s = %d in header, %d in protocol.go", name, got, w)
		}
	}

	// Every request string, in order, and no extras.
	nstr := 0
	for name := range defs {
		if strings.HasPrefix(name, "DSVR_STR_") {
			nstr++
		}
	}
	if nstr != len(requestStrings) {
		t.Errorf("header defines %d DSVR_STR_* indexes, protocol.go has %d request strings", nstr, len(requestStrings))
	}
	for i, s := range requestStrings {
		name := "DSVR_STR_" + strings.ToUpper(s)
		got, ok := defs[name]
		if !ok {
			t.Errorf("header does not define %s", name)
			continue
		}
		if got != uint64(i) {
			t.Errorf("%s = %d in header, position %d in requestStrings", name, got, i)
		}
	}

	// The reason list is contiguous 0..FailClosed; a new reason must be added
	// to the header and to the table above.
	reasons := 0
	for name := range defs {
		if strings.HasPrefix(name, "DSVR_REASON_") {
			reasons++
		}
	}
	if reasons != int(ReasonFailClosed)+1 {
		t.Errorf("header defines %d reasons, protocol.go defines %d", reasons, int(ReasonFailClosed)+1)
	}
}
