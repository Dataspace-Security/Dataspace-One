//go:build windows

package installtag

import "os"

// downloadRecord is the Zone.Identifier stream Windows writes beside a
// download (HostUrl, ReferrerUrl).
func downloadRecord(path string) [][]byte {
	if b, err := os.ReadFile(path + ":Zone.Identifier"); err == nil {
		return [][]byte{b}
	}
	return nil
}
