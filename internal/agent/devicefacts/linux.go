package devicefacts

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// No build tag: these readers take their roots as arguments so they are
// tested on every platform against a fake /proc and /sys. linux_native.go
// calls them with the real ones.

// rootSource returns the device the root filesystem is mounted from, from
// a /proc/self/mounts listing; empty when "/" is not listed.
func rootSource(mounts io.Reader) string {
	src := ""
	sc := bufio.NewScanner(mounts)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[1] == "/" {
			src = f[0] // the last mount on "/" wins, as the kernel stacks them
		}
	}
	return src
}

// linuxEncryption decides whether the root filesystem sits on dm-crypt
// (LUKS): the root's block device, or anything below it (LVM on LUKS), is a
// device-mapper target whose uuid starts with "CRYPT-". sysRoot is /sys and
// devRoot is /dev. A root on a plain partition is "off"; a source this
// cannot resolve to a block device (overlay, a network filesystem, a
// container) is unknown.
func linuxEncryption(src, sysRoot, devRoot string) (state, method string) {
	if src == "" || !strings.HasPrefix(src, "/dev/") {
		return "", ""
	}
	// /dev/mapper/name and /dev/disk/by-* are links to /dev/dm-N or sdXN.
	name := filepath.Base(src)
	if target, err := filepath.EvalSymlinks(filepath.Join(devRoot, strings.TrimPrefix(src, "/dev/"))); err == nil {
		name = filepath.Base(target)
	}
	block := blockDir(sysRoot, name)
	if block == "" {
		return "", ""
	}
	if cryptBelow(block, 0) {
		return protocol.DiskEncryptionOn, "LUKS"
	}
	return protocol.DiskEncryptionOff, ""
}

// blockDir finds the sysfs directory of a block device or partition.
func blockDir(sysRoot, name string) string {
	if d := filepath.Join(sysRoot, "block", name); exists(d) {
		return d
	}
	// A partition lives under its disk: /sys/class/block/sda2 links there.
	if d, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "block", name)); err == nil && exists(d) {
		return d
	}
	return ""
}

func cryptBelow(dir string, depth int) bool {
	if depth > 8 {
		return false
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "dm", "uuid")); err == nil &&
		strings.HasPrefix(strings.TrimSpace(string(raw)), "CRYPT-") {
		return true
	}
	ents, err := os.ReadDir(filepath.Join(dir, "slaves"))
	if err != nil {
		return false
	}
	for _, e := range ents {
		below, err := filepath.EvalSymlinks(filepath.Join(dir, "slaves", e.Name()))
		if err != nil {
			continue
		}
		if cryptBelow(below, depth+1) {
			return true
		}
	}
	return false
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// linuxSessionUser picks the person signed in on a Linux machine from
// /run/user, where systemd-logind keeps a directory per user with a session:
// the lowest uid at or above firstUID (a person, not a system account).
// lookup turns a uid into a login name. Empty when nobody is signed in.
func linuxSessionUser(runUser string, firstUID int, lookup func(uid string) string) string {
	ents, err := os.ReadDir(runUser)
	if err != nil {
		return ""
	}
	var uids []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil && n >= firstUID && n < 65534 {
			uids = append(uids, n)
		}
	}
	sort.Ints(uids)
	for _, u := range uids {
		if name := lookup(strconv.Itoa(u)); name != "" {
			return name
		}
	}
	return ""
}
