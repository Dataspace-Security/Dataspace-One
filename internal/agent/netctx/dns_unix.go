//go:build !windows

package netctx

import (
	"os"
	"strings"
)

// resolvConf is where Linux and macOS publish the resolver's search list
// (macOS writes it for compatibility from the System Configuration store).
var resolvConf = "/etc/resolv.conf"

func dnsSuffixes() []string {
	raw, err := os.ReadFile(resolvConf)
	if err != nil {
		return nil
	}
	return parseResolvConf(string(raw))
}

// parseResolvConf returns the "domain" and "search" entries.
func parseResolvConf(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") {
			continue
		}
		if fields[0] == "domain" || fields[0] == "search" {
			out = append(out, fields[1:]...)
		}
	}
	return out
}
