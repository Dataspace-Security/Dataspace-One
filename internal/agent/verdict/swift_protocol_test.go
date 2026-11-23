package verdict

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// TestSwiftProtocolMatches keeps the macOS extension's constants
// (deploy/shims/macos/Sources/DSSOneShimCore/Protocol.swift) in lock-step
// with protocol.go, the way TestHeaderMatchesProtocol does for the C header.
// The Swift side is never compiled here; this at least stops it drifting.
func TestSwiftProtocolMatches(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "shims", "macos",
		"Sources", "DSSOneShimCore", "Protocol.swift"))
	if err != nil {
		t.Fatalf("read Protocol.swift: %v", err)
	}

	got := map[string]uint64{}
	re := regexp.MustCompile(`(?m)^\s*public static let (\w+): \w+ = (0x[0-9A-Fa-f]+|[0-9]+)\s*$`)
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		v, err := strconv.ParseUint(m[2], 0, 64)
		if err != nil {
			t.Fatalf("parse %s: %v", m[1], err)
		}
		got[m[1]] = v
	}

	want := map[string]uint64{
		"magic":              uint64(Magic),
		"version":            uint64(Version),
		"maxFrameBytes":      MaxFrameBytes,
		"requestHeaderBytes": requestHeaderBytes,
		"responseBytes":      responseBytes,
		"shimTimeoutMs":      uint64(ShimDeadline.Milliseconds()),
		"decisionAllow":      uint64(DecisionAllow),
		"decisionDeny":       uint64(DecisionDeny),
		"reasonPolicyAllow":  uint64(ReasonPolicyAllow),
		"reasonPolicyDeny":   uint64(ReasonPolicyDeny),
		"reasonTimeout":      uint64(ReasonTimeout),
		"reasonUnavailable":  uint64(ReasonUnavailable),
		"reasonSuppressed":   uint64(ReasonSuppressed),
		"reasonFailClosed":   uint64(ReasonFailClosed),
	}
	for name, w := range want {
		g, ok := got[name]
		switch {
		case !ok:
			t.Errorf("Protocol.swift does not define DSVR.%s", name)
		case g != w:
			t.Errorf("DSVR.%s = %d in Protocol.swift, %d in protocol.go", name, g, w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("Protocol.swift defines %d constants, this test knows %d; add the new one here", len(got), len(want))
	}

	// The wire order of the strings.
	order := regexp.MustCompile(`\[sid, channel, operation, user, process, path, destKind, destVolume, destSerial\]`)
	if !order.Match(raw) {
		t.Error("VerdictRequest.wireStrings is not in requestStrings order")
	}
	if len(requestStrings) != 9 {
		t.Errorf("protocol.go has %d request strings; update wireStrings in Protocol.swift", len(requestStrings))
	}
}
