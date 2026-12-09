package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/filecrypt"
)

// runOpen opens a file the encrypt verdict encrypted (".dssenc"), through
// the running agent: run as the person who wants it, it writes the original
// beside the encrypted file (or to -o) with that person's permissions.
func runOpen(args []string) error {
	fs := flag.NewFlagSet("open", flag.ExitOnError)
	outPath := fs.String("o", "", "where to write the opened file (default: beside it, without .dssenc)")
	socket := fs.String("socket", agent.OpenSocketPath, "the agent's socket (a named pipe on Windows)")
	launch := fs.Bool("launch", false, "open the result in its usual application, and show errors in a window (what a double-click on a .dssenc file runs)")
	_ = fs.Parse(reorderFlags(args))
	if *launch {
		dest, err := openFile(fs.Args(), *outPath, *socket, true)
		if err != nil {
			showOpenError(err)
			return err
		}
		return launchFile(dest)
	}
	dest, err := openFile(fs.Args(), *outPath, *socket, false)
	if err != nil {
		return err
	}
	fmt.Println(dest)
	return nil
}

// openFile opens the one named file and returns where the original was
// written. With unique, an existing file of that name is kept and the result
// gets a numbered name instead ("report (2).pdf"): a second double-click must
// not fail.
func openFile(names []string, outPath, socket string, unique bool) (string, error) {
	if len(names) != 1 {
		return "", errors.New("usage: dssone-agent open <file.dssenc> [-o <output>] [-launch]")
	}
	path := names[0]
	if socket == "" {
		return "", errors.New("opening encrypted files is not available on this system yet")
	}
	in, err := os.Open(path) // #nosec G304 -- the file the person asked to open
	if err != nil {
		return "", err
	}
	defer in.Close()
	dir := filepath.Dir(path)
	if outPath != "" {
		dir = filepath.Dir(outPath)
	}
	tmp, err := os.CreateTemp(dir, ".dssone-open-*")
	if err != nil {
		return "", err
	}
	name, err := agent.OpenEncrypted(socket, in, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	dest := outPath
	if dest == "" {
		dest = strings.TrimSuffix(path, filecrypt.Extension)
		if dest == path || filepath.Base(dest) == "" {
			dest = filepath.Join(dir, filepath.Base(name))
		}
	}
	if _, err := os.Lstat(dest); err == nil {
		if !unique {
			_ = os.Remove(tmp.Name())
			return "", fmt.Errorf("%s already exists; choose another name with -o", dest)
		}
		dest = freeName(dest)
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return dest, nil
}

// freeName is the first "name (n).ext" beside path that does not exist.
func freeName(path string) string {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	for n := 2; n < 10000; n++ {
		p := fmt.Sprintf("%s (%d)%s", base, n, ext)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p
		}
	}
	return path
}



// boolFlags take no value, so the argument after one is not consumed.
var boolFlags = map[string]bool{"-launch": true, "--launch": true}

// reorderFlags lets flags follow the file name.
func reorderFlags(args []string) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flags = append(flags, args[i])
			if !strings.Contains(args[i], "=") && !boolFlags[args[i]] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		rest = append(rest, args[i])
	}
	return append(flags, rest...)
}
