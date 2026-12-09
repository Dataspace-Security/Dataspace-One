//go:build linux

package appcontrol

import (
	"strings"
	"testing"
)

func TestParseMountinfo(t *testing.T) {
	in := `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:5 / /proc rw - proc proc rw
24 22 8:2 / /mnt/my\040disk rw - xfs /dev/sdb1 rw
`
	got := parseMountinfo(strings.NewReader(in))
	if len(got) != 2 || got[0] != "/" || got[1] != "/mnt/my disk" {
		t.Fatalf("mounts = %q", got)
	}
}
