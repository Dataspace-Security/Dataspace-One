//go:build !linux && !darwin && !windows

package installtag

func downloadRecord(string) [][]byte { return nil }
