//go:build !linux && !windows && !darwin && !freebsd && !netbsd && !openbsd

package procstat

import "errors"

func self() (Sample, error) {
	return Sample{}, errors.New("procstat: not supported on this platform")
}
