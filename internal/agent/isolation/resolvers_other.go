//go:build !windows

package isolation

import (
	"net/netip"
	"os"
)

// SystemResolvers are the DNS servers this device asks: resolv.conf, and
// systemd-resolved's upstream list where the stub at 127.0.0.53 fronts it.
func SystemResolvers() []netip.Addr {
	var out []netip.Addr
	for _, p := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		if data, err := os.ReadFile(p); err == nil {
			out = append(out, ParseResolvConf(string(data))...)
		}
	}
	return out
}
