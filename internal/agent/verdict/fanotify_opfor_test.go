package verdict

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// stubProbe is a WritableProbe that answers from a table, so opForMount can
// be exercised without sysfs.
type stubProbe struct {
	answer bool
	calls  int
}

func (s *stubProbe) Writable(dev, source string) bool {
	s.calls++
	return s.answer
}

func usbMount(flags, dev, source string) mountPoint {
	return mountPoint{Point: "/media/u", Dev: dev, Flags: flags, FSType: "vfat", Source: source}
}

// TestOpForMount is the write-classification rule: a gated open is labelled a
// write only when every signal is positive at once -- a removable channel, a
// file that is empty at open time, a mount that is not read-only, and a
// device the probe positively proves writable. Every uncertainty degrades to
// the read classification, which is the fail-open direction.
func TestOpForMount(t *testing.T) {
	tests := []struct {
		name    string
		channel string
		m       mountPoint
		zero    bool
		probe   WritableProbe
		want    string
	}{
		{"zero-byte open, writable stick", collector.ChannelUSB, usbMount("rw,nosuid", "8:17", "/dev/sdb1"), true, &stubProbe{answer: true}, collector.OpWrite},
		{"non-empty open stays a read", collector.ChannelUSB, usbMount("rw,nosuid", "8:17", "/dev/sdb1"), false, &stubProbe{answer: true}, collector.OpRead},
		{"read-only mount stays a read", collector.ChannelUSB, usbMount("ro,nosuid", "8:17", "/dev/sdb1"), true, &stubProbe{answer: true}, collector.OpRead},
		{"probe says not writable stays a read", collector.ChannelUSB, usbMount("rw,nosuid", "8:17", "/dev/sdb1"), true, &stubProbe{answer: false}, collector.OpRead},
		{"no probe at all stays a read", collector.ChannelUSB, usbMount("rw,nosuid", "8:17", "/dev/sdb1"), true, nil, collector.OpRead},
		{"network share keeps the read classification", collector.ChannelNetworkShare, mountPoint{Point: "/mnt/s", Dev: "0:0", Flags: "rw", FSType: "nfs", Source: "srv:/x"}, true, &stubProbe{answer: true}, collector.OpRead},
		{"rw flags without ro among other options", collector.ChannelUSB, usbMount("rw,nosuid,nodev", "8:17", "/dev/sdb1"), true, &stubProbe{answer: true}, collector.OpWrite},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := opForMount(tc.channel, tc.m, tc.zero, tc.probe); got != tc.want {
				t.Errorf("opForMount = %q, want %q", got, tc.want)
			}
		})
	}

	// A write answer must have consulted the probe; a read answer on a zero
	// size must not have needed it, or the fail-open path would pay for sysfs
	// reads it will never use.
	used := &stubProbe{answer: true}
	_ = opForMount(collector.ChannelUSB, usbMount("rw", "8:17", "/dev/sdb1"), true, used)
	if used.calls != 1 {
		t.Errorf("writable case consulted the probe %d times, want 1", used.calls)
	}
	skipped := &stubProbe{answer: true}
	_ = opForMount(collector.ChannelNetworkShare, mountPoint{Point: "/mnt/s", Dev: "0:0", Flags: "rw", FSType: "nfs"}, true, skipped)
	if skipped.calls != 0 {
		t.Errorf("non-usb case consulted the probe %d times, want 0", skipped.calls)
	}
}

// mountedReadonly is the kernel's own "no write can ever land here" answer.
func TestMountedReadonly(t *testing.T) {
	cases := map[string]struct {
		flags string
		want  bool
	}{
		"bare ro":          {"ro", true},
		"ro first of many": {"ro,nosuid,nodev", true},
		"ro last of many":  {"nosuid,nodev,ro", true},
		"rw is not ro":     {"rw,nosuid", false},
		"empty flags":      {"", false},
		"remount-readonly": {"rw,ro", true},
	}
	for name, tc := range cases {
		if got := mountedReadonly(mountPoint{Flags: tc.flags}); got != tc.want {
			t.Errorf("%s: mountedReadonly(%q) = %v, want %v", name, tc.flags, got, tc.want)
		}
	}
}
