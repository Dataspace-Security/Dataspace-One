package procstat

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

// clockTicks is USER_HZ, which the kernel fixes at 100 for /proc on every
// architecture Linux agents ship for.
const clockTicks = 100

func self() (Sample, error) {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return Sample{}, err
	}
	// The command name is in parentheses and may contain spaces; the fields
	// counted below start after its closing parenthesis (field 3, state).
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return Sample{}, errors.New("procstat: unexpected /proc/self/stat")
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 22 {
		return Sample{}, errors.New("procstat: short /proc/self/stat")
	}
	utime, err1 := strconv.ParseUint(f[11], 10, 64) // field 14
	stime, err2 := strconv.ParseUint(f[12], 10, 64) // field 15
	rss, err3 := strconv.ParseInt(f[21], 10, 64)    // field 24, in pages
	if err := errors.Join(err1, err2, err3); err != nil {
		return Sample{}, err
	}
	return Sample{
		CPU: time.Duration(utime+stime) * time.Second / clockTicks,
		RSS: rss * int64(os.Getpagesize()),
	}, nil
}
