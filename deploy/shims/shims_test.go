// Package shims_test checks the parts of the kernel and system-extension
// shims that can be checked on a Linux build host: the wire format each side
// writes, against Go's encoder, and the honesty of the documentation.
//
// What this does NOT check: that any driver or extension compiles with the
// WDK or Xcode, loads, or works. Nothing here has been built with either.
package shims_test

import (
	"bytes"
	"encoding/hex"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// goldenRequest is the request every implementation encodes for the golden
// test. Keep in step with golden[] in windows/minifilter/test/frame_harness.c
// and goldenRequest in macos/Tests/DSSOneShimCoreTests/FrameTests.swift.
func goldenRequest() verdict.Request {
	return verdict.Request{
		ID:         0x0102030405060708,
		PID:        4242,
		Size:       123456789,
		SID:        "S-1-5-21-1-2-3-1001",
		Channel:    "usb",
		Operation:  "write",
		User:       "",
		Process:    `C:\Windows\explorer.exe`,
		Path:       "E:\\payroll \u20b9 Q3.xlsx",
		DestKind:   "removable",
		DestVolume: "E:",
		DestSerial: "0401abcd",
	}
}

func goldenDeny() verdict.Response {
	return verdict.Response{ID: 0x0102030405060708, Decision: verdict.DecisionDeny, Reason: verdict.ReasonPolicyDeny}
}

func golden(t *testing.T, name string, got []byte) string {
	t.Helper()
	path := filepath.Join("testdata", name)
	want := hex.EncodeToString(got) + "\n"
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (run with -update to create it): %v", path, err)
	}
	if string(raw) != want {
		t.Errorf("%s does not match what Go encodes; regenerate with -update only if protocol.go changed on purpose", path)
	}
	return strings.TrimSpace(string(raw))
}

// The golden files are what Go writes. The C and Swift sides are compared
// with them, so all three agree byte for byte.
func TestGoldenFramesAreWhatGoEncodes(t *testing.T) {
	var req, resp bytes.Buffer
	if err := verdict.EncodeRequest(&req, goldenRequest()); err != nil {
		t.Fatal(err)
	}
	if err := verdict.EncodeResponse(&resp, goldenDeny()); err != nil {
		t.Fatal(err)
	}
	golden(t, "request.hex", req.Bytes())
	golden(t, "response_deny.hex", resp.Bytes())

	back, err := verdict.DecodeRequest(bytes.NewReader(req.Bytes()))
	if err != nil || back != goldenRequest() {
		t.Errorf("round trip: %+v, %v", back, err)
	}
}

func hostCC(t *testing.T) string {
	t.Helper()
	for _, cc := range []string{os.Getenv("CC"), "cc", "gcc", "clang"} {
		if cc == "" {
			continue
		}
		if p, err := exec.LookPath(cc); err == nil {
			return p
		}
	}
	t.Skip("no host C compiler; the C frame codec is not checked")
	return ""
}

// The driver's frame codec (windows/minifilter/dsvr_frame.c) is plain C99 and
// is the one piece of driver code that is compiled and run here. It must
// write exactly the golden frame and judge responses fail-open.
func TestCFrameCodecMatchesGo(t *testing.T) {
	cc := hostCC(t)
	reqHex := golden(t, "request.hex", mustEncodeRequest(t))
	denyHex := golden(t, "response_deny.hex", mustEncodeDeny(t))

	// Sanitizers when the toolchain and the environment allow them (an
	// LD_PRELOAD on the host can stop ASan's runtime from starting); plain
	// otherwise. Only an environment failure falls through: a failed check
	// in the harness ("FAIL:" on stderr) fails the test.
	var lastErr string
	variants := [][]string{
		{"-fsanitize=address,undefined", "-fno-sanitize-recover=all"},
		{"-fsanitize=undefined", "-fno-sanitize-recover=all"},
		nil,
	}
	for i, extra := range variants {
		last := i == len(variants)-1
		bin := filepath.Join(t.TempDir(), "frame_harness")
		args := append(append([]string{}, extra...),
			"-std=c99", "-O1", "-Wall", "-Wextra", "-Werror", "-pedantic",
			"-Iinclude", "-Iwindows/minifilter",
			"windows/minifilter/test/frame_harness.c", "windows/minifilter/dsvr_frame.c",
			"-o", bin)
		if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
			if last {
				t.Fatalf("compile the C frame codec: %v\n%s", err, out)
			}
			lastErr = string(out)
			continue
		}

		cmd := exec.Command(bin, denyHex)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err != nil && !last && !strings.Contains(stderr.String(), "FAIL:") {
			lastErr = stderr.String() // the sanitizer runtime could not start here
			continue
		}
		if err != nil {
			t.Fatalf("frame harness failed (%v): %v\n%s", extra, err, stderr.String())
		}
		if got := strings.TrimSpace(stdout.String()); got != reqHex {
			t.Errorf("C frame differs from Go's\n C: %s\nGo: %s", got, reqHex)
		}
		t.Logf("C frame codec checked with flags %v", extra)
		return
	}
	t.Fatalf("C frame codec could not be run: %s", lastErr)
}

func mustEncodeRequest(t *testing.T) []byte {
	var b bytes.Buffer
	if err := verdict.EncodeRequest(&b, goldenRequest()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func mustEncodeDeny(t *testing.T) []byte {
	var b bytes.Buffer
	if err := verdict.EncodeResponse(&b, goldenDeny()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Every README for Windows says, in so many words, that the code is
// unsigned and never loaded, and whether CI builds it. A shim that reads as
// shippable when it has never run is the failure this guards against.
func TestWindowsDocsSayTheCodeIsUnbuilt(t *testing.T) {
	checkBanner(t,
		filepath.Join("windows", "README.md"),
		filepath.Join("windows", "BUILD.md"),
		filepath.Join("windows", "SIGNING_CHECKLIST.md"),
		filepath.Join("windows", "minifilter", "README.md"),
		filepath.Join("windows", "wfp", "README.md"),
	)
}

func checkBanner(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		head := string(raw)
		if len(head) > 600 {
			head = head[:600]
		}
		for _, phrase := range []string{"NOT FUNCTIONAL", "NEVER SIGNED", "NEVER LOADED"} {
			if !strings.Contains(head, phrase) {
				t.Errorf("%s: banner does not say %q", path, phrase)
			}
		}
		// Built in CI or not built at all, the banner says which: a
		// shim that compiles is still not a shim that runs.
		if !strings.Contains(head, "NEVER COMPILED") && !strings.Contains(head, "BUILT UNSIGNED IN CI") {
			t.Errorf("%s: banner says neither NEVER COMPILED nor BUILT UNSIGNED IN CI", path)
		}
	}
}
