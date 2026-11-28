//go:build darwin

package origin

import "golang.org/x/sys/unix"

// whereFromsAttr is the extended attribute Safari, Chrome, Firefox, Mail and
// AirDrop write on what they save: a binary plist of the download URL and
// the page it came from.
const whereFromsAttr = "com.apple.metadata:kMDItemWhereFroms"

// readMarks reads kMDItemWhereFroms. A file with no attribute -- copied in
// from a volume that does not keep them, or saved by an application that
// does not write it -- has no known origin.
func readMarks(path string) []string {
	size, err := unix.Getxattr(path, whereFromsAttr, nil)
	if err != nil || size <= 0 || size > maxMarkBytes {
		return nil
	}
	buf := make([]byte, size)
	n, err := unix.Getxattr(path, whereFromsAttr, buf)
	if err != nil || n <= 0 {
		return nil
	}
	urls, err := ParseWhereFroms(buf[:n])
	if err != nil {
		return nil
	}
	return urls
}
