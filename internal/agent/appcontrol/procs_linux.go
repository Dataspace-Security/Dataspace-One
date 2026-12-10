//go:build linux

package appcontrol

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// ListProcesses reads /proc.
func ListProcesses() ([]Proc, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	users := map[uint32]string{}
	var out []Proc
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		ppid, start, ok := ParseProcStat(string(stat))
		if !ok {
			continue
		}
		p := Proc{PID: int32(pid), PPID: ppid, Start: start}
		p.Exe, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		p.Exe = strings.TrimSuffix(p.Exe, " (deleted)")
		if fi, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				p.Root = st.Uid == 0
				name, seen := users[st.Uid]
				if !seen {
					name = strconv.Itoa(int(st.Uid))
					if u, err := user.LookupId(name); err == nil {
						name = u.Username
					}
					users[st.Uid] = name
				}
				p.User = name
			}
		}
		out = append(out, p)
	}
	return out, nil
}
