//go:build linux

package verdict

// Probing a block device's write-ability out of sysfs, as a WritableProbe.
//
// The question a zero-byte open on a removable mount has to answer is not
// "is this media removable" -- the mount table already said that -- but
// "could a write to it succeed at all". A read-only stick refuses the byte
// at the kernel level before any label could matter; a writable stick is
// where data actually leaves the machine.
//
// sysfsWritableProbe is the production probe. It reads the kernel's own
// read-only flag, and its "unknown -> not writable" rule is the one that
// keeps the write classification honest on every host:
//
//   - /sys/dev/block/<dev>/ro names the mounted device by the mountinfo
//     major:minor, the way the kernel names it. A positive read of "0" is
//     the only thing that says "writable".
//   - that entry can be absent (some kernels, some filesystems) and the
//     mount's source names the block device directly; the class entry and
//     its parent disk carry the flag too, so fall back to
//     /sys/class/block/<source>/ro and the disk level one above it. The
//     fallback exists because a partition's own flag and the disk's flag
//     both mean "the stick is read-only", and either one refusing is a
//     refusal.
//
// Every other outcome -- no flag anywhere, an unreadable file, a source
// that is not a block device, or a major:minor that names no block
// device -- answers "not writable", and the classification degrades to the
// read operation, which is the covered legacy path. The probe never
// invents a positive answer: that is the fail-open direction this feature
// must have.
//
// The two lookups are injected functions so the probe is testable behind
// the WritableProbe interface without a real sysfs: newSysfsWritableProbe
// wires the production paths, a fake filesystem is the same struct with
// its own functions.

import (
	"os"
	"path/filepath"
	"strings"
)

type sysfsWritableProbe struct {
	// readRO answers "what does the ro flag at path say"; ok is false
	// when the flag is not there at all.
	readRO func(path string) ([]byte, error)
	// resolveBlock resolves /sys/class/block/<name> to the sysfs
	// directory that carries the disk-level flags.
	resolveBlock func(name string) (string, error)
}

// newSysfsWritableProbe builds the probe over the real sysfs layout.
func newSysfsWritableProbe() sysfsWritableProbe {
	return sysfsWritableProbe{
		readRO: os.ReadFile,
		resolveBlock: func(name string) (string, error) {
			return filepath.EvalSymlinks("/sys/class/block/" + name)
		},
	}
}

// Writable reports whether the device a mount sits on can be written to.
// See WritableProbe for the contract: false means "not proven writable",
// which includes every kind of unknown.
func (p sysfsWritableProbe) Writable(dev, source string) bool {
	readRO, resolve := p.readRO, p.resolveBlock

	// The mounted device, named the way /sys/dev/block names it: the
	// mountinfo major:minor, verbatim.
	if ro, ok := readFlag(readRO, "/sys/dev/block/"+dev+"/ro"); ok {
		return !ro
	}

	// Fall back to the source-named class entry. The source is a device
	// path like /dev/sdb1 on removable media; the class entry's flag and
	// the parent disk's flag both say "the stick is read-only", so either
	// refusing is a refusal.
	name := filepath.Base(source)
	if name == "" || name == "." || !strings.HasPrefix(source, "/dev/") {
		return false
	}
	resolved, err := resolve(name)
	if err != nil {
		return false
	}
	for _, dir := range []string{resolved, filepath.Dir(resolved)} {
		if ro, ok := readFlag(readRO, filepath.Join(dir, "ro")); ok {
			return !ro
		}
	}
	return false
}

// readFlag reads a sysfs ro flag. Only a file that positively says "1" is a
// read-only answer; "0" says writable; a missing or unreadable file says
// nothing at all, which the caller treats as not-proven-writable.
func readFlag(read func(string) ([]byte, error), path string) (ro bool, ok bool) {
	b, err := read(path)
	if err != nil {
		return false, false
	}
	return strings.TrimSpace(string(b)) == "1", true
}
