//go:build windows

package origin

import (
	"io"
	"os"
)

// readMarks reads the Mark of the Web: the Zone.Identifier alternate data
// stream, opened as "<path>:Zone.Identifier". NTFS and ReFS keep it; a file
// on FAT32, exFAT or a network share that does not carry streams has none,
// and neither does a file the browser saved before it learned to write one.
func readMarks(path string) []string {
	f, err := os.Open(path + ":Zone.Identifier")
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMarkBytes))
	if err != nil {
		return nil
	}
	info := ParseZoneIdentifier(data)
	// HostUrl first: where the bytes were fetched from is the more specific
	// of the two, and the order is what SourceDomains promises.
	return []string{info.HostURL, info.ReferrerURL}
}
