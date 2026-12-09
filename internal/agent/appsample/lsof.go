package appsample

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// Proc is one running process as ps lists it.
type Proc struct {
	PID  int
	User string
	Exe  string
}

// ParsePS reads `ps -axww -o pid=,user=,comm=` output. comm is the
// executable's path on macOS and may contain spaces ("/Applications/Microsoft
// Teams.app/Contents/MacOS/MSTeams"), so it is everything after the second
// field.
func ParsePS(out []byte) []Proc {
	var procs []Proc
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil || pid <= 0 {
			continue
		}
		// The command starts after the pid and the user, wherever they end.
		rest := strings.TrimSpace(strings.TrimPrefix(line, f[0]))
		rest = strings.TrimSpace(strings.TrimPrefix(rest, f[1]))
		procs = append(procs, Proc{PID: pid, User: f[1], Exe: rest})
	}
	return procs
}

// ParseLsof reads `lsof -n -P -F ftn -p ...` output: a "p" line starts a
// process, then per open file an "f" (descriptor), "t" (type) and "n"
// (name) line. Only regular files ("tREG") on numbered descriptors are kept
// -- not the executable, its libraries or the working directory.
func ParseLsof(out []byte, procs map[int]Proc) []OpenFile {
	var files []OpenFile
	var cur Proc
	var have bool
	var fd, typ string
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			pid, err := strconv.Atoi(v)
			cur, have = procs[pid], err == nil
			if have && cur.PID == 0 {
				cur.PID = pid
			}
			fd, typ = "", ""
		case 'f':
			fd, typ = v, ""
		case 't':
			typ = v
		case 'n':
			if !have || typ != "REG" || fd == "" || fd[0] < '0' || fd[0] > '9' {
				continue
			}
			files = append(files, OpenFile{PID: cur.PID, Exe: cur.Exe, User: cur.User, Path: v})
		}
	}
	return files
}
