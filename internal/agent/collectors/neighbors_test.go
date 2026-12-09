package collectors

import (
	"strings"
	"testing"
)

func TestParseNeighborTables(t *testing.T) {
	linux := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n" +
		"192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	got := ParseProcNetARP(strings.NewReader(linux))
	if len(got) != 1 || got[0].IP != "192.168.1.1" || got[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("linux %+v", got)
	}

	win := "\r\nInterface: 10.0.0.5 --- 0x6\r\n  Internet Address      Physical Address      Type\r\n" +
		"  10.0.0.1              00-11-22-33-44-55     dynamic   \r\n" +
		"  10.0.0.255            ff-ff-ff-ff-ff-ff     static    \r\n"
	got = ParseWindowsARP(win)
	if len(got) != 2 || got[0].MAC != "00-11-22-33-44-55" {
		t.Fatalf("windows %+v", got)
	}

	mac := "? (192.168.0.1) at a:b:c:d:e:f on en0 ifscope [ethernet]\n" +
		"? (192.168.0.7) at (incomplete) on en0 ifscope [ethernet]\n"
	got = ParseBSDARP(mac)
	if len(got) != 1 || got[0].MAC != "0a:0b:0c:0d:0e:0f" {
		t.Fatalf("macos %+v", got)
	}
}
