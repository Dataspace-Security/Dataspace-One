//go:build linux || darwin

package installtag

import "golang.org/x/sys/unix"

// downloadAttrs are where browsers record a download's address: macOS
// (Safari, Chrome, Firefox) and the freedesktop attributes Chrome and
// Firefox set on Linux.
var downloadAttrs = []string{
	"com.apple.metadata:kMDItemWhereFroms",
	"user.xdg.origin.url",
	"user.xdg.referrer.url",
}

func downloadRecord(path string) [][]byte {
	var out [][]byte
	for _, name := range downloadAttrs {
		buf := make([]byte, 8192)
		n, err := unix.Getxattr(path, name, buf)
		if err == nil && n > 0 {
			out = append(out, buf[:n])
		}
	}
	return out
}
