//go:build unix

package backup

import "syscall"

// freeSpace returns the fraction of free blocks on the partition containing path.
func freeSpace(path string) float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 1.0
	}
	if st.Blocks == 0 {
		return 1.0
	}
	return float64(st.Bfree) / float64(st.Blocks)
}

// needsPrune reports whether the backup partition has less than 10% free space.
func needsPrune(path string) bool {
	return freeSpace(path) < 0.10
}
