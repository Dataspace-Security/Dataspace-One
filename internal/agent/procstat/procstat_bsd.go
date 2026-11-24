//go:build darwin || freebsd || netbsd || openbsd

package procstat

import (
	"syscall"
	"time"
)

// CPU from getrusage. Resident memory is left unknown: getrusage gives only
// the peak (ru_maxrss), and the current figure needs Mach calls through cgo,
// which the agent does not use.
func self() (Sample, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return Sample{}, err
	}
	return Sample{CPU: time.Duration(ru.Utime.Nano() + ru.Stime.Nano())}, nil
}
