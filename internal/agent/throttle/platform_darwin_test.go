//go:build darwin

package throttle

import "testing"

func TestTetheredPort(t *testing.T) {
	ports := `
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:ff

Hardware Port: iPhone USB
Device: en7
Ethernet Address: N/A

Hardware Port: Bluetooth PAN
Device: en5
`
	for dev, want := range map[string]bool{"en0": false, "en7": true, "en5": true, "en9": false} {
		if got := tetheredPort(ports, dev); got != want {
			t.Errorf("%s: %v, want %v", dev, got, want)
		}
	}
}
