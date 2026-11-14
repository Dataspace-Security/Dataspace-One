//go:build linux

package verdict

import (
	"errors"
	"path/filepath"
	"testing"
)

// fakeSysfs is a WritableProbe over an in-memory ro-flag table: the same
// lookup shape as production, none of the filesystem.
func fakeSysfs(devRO, blockRO map[string]string, missing ...string) sysfsWritableProbe {
	read := func(path string) ([]byte, error) {
		if contains(missing, path) {
			return nil, errors.New("no such file")
		}
		if v, ok := devRO[path]; ok {
			return []byte(v), nil
		}
		if v, ok := blockRO[path]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no such file")
	}
	resolve := func(name string) (string, error) {
		// /sys/class/block/<name> resolves to its own directory; the disk
		// level one up is where the disk's flag lives in production.
		return "/sys/class/block/" + name, nil
	}
	return sysfsWritableProbe{readRO: read, resolveBlock: resolve}
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func TestSysfsWritableProbe(t *testing.T) {
	// dev/block carries the mounted device's own flag.
	p := fakeSysfs(map[string]string{"/sys/dev/block/8:17/ro": "0"}, nil)
	if !p.Writable("8:17", "/dev/sdb1") {
		t.Error("a device whose flag is 0 must be reported writable")
	}
	ro := fakeSysfs(map[string]string{"/sys/dev/block/8:17/ro": "1"}, nil)
	if ro.Writable("8:17", "/dev/sdb1") {
		t.Error("a device whose flag is 1 must not be reported writable")
	}

	// The dev/block entry is absent; the class entry (the partition) says 0.
	classRO := fakeSysfs(nil, map[string]string{"/sys/class/block/sdb1/ro": "0"})
	if !classRO.Writable("8:17", "/dev/sdb1") {
		t.Error("the class-level 0 flag must prove the device writable")
	}
	classRO1 := fakeSysfs(nil, map[string]string{"/sys/class/block/sdb1/ro": "1"})
	if classRO1.Writable("8:17", "/dev/sdb1") {
		t.Error("the class-level 1 flag must refuse the write")
	}

	// The partition flag is absent; the parent disk's flag (the directory one
	// level up) says 1: the stick is read-only at the disk level.
	diskRO := fakeSysfs(nil, map[string]string{filepath.Dir("/sys/class/block/sdb1") + "/ro": "1"})
	if diskRO.Writable("8:17", "/dev/sdb1") {
		t.Error("the disk-level read-only flag must refuse the write")
	}

	// No flag anywhere: unknown, which is not writable.
	none := fakeSysfs(nil, nil,
		"/sys/dev/block/8:17/ro", "/sys/class/block/sdb1/ro",
		filepath.Dir("/sys/class/block/sdb1")+"/ro")
	if none.Writable("8:17", "/dev/sdb1") {
		t.Error("no readable flag at all must not be reported writable")
	}

	// A source that is not a /dev/ block device cannot be probed.
	badSource := fakeSysfs(nil, nil, "/sys/dev/block/8:17/ro")
	if badSource.Writable("8:17", "tmpfs") {
		t.Error("a non-block source must not be reported writable")
	}

	// A dev that is 0:0 is not a block device at all; with no flags the probe
	// must stay silent.
	zeros := fakeSysfs(nil, nil, "/sys/dev/block/0:0/ro")
	if zeros.Writable("0:0", "nfs_srv") {
		t.Error("a 0:0 device with no flags must not be reported writable")
	}
}

// readFlag is the one-line answer "what does the kernel's flag say".
func TestReadFlag(t *testing.T) {
	cases := map[string]struct {
		give   []byte
		err    error
		wantRO bool
		wantOK bool
	}{
		"zero":  {[]byte("0\n"), nil, false, true},
		"one":   {[]byte("1"), nil, true, true},
		"miss":  {nil, errors.New("no such file"), false, false},
		"empty": {[]byte{}, nil, false, true}, // an empty flag is not "1"
	}
	for name, tc := range cases {
		gotRO, gotOK := readFlag(func(string) ([]byte, error) { return tc.give, tc.err }, "/nowhere")
		if gotRO != tc.wantRO || gotOK != tc.wantOK {
			t.Errorf("%s: readFlag = (%v, %v), want (%v, %v)", name, gotRO, gotOK, tc.wantRO, tc.wantOK)
		}
	}
}
