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
	socket := fs.String("socket", agent.OpenSocketPath, "the agent's socket")
	_ = fs.Parse(reorderFlags(args))
	if fs.NArg() != 1 {
		return errors.New("usage: dssone-agent open <file.dssenc> [-o <output>]")
	}
	if *socket == "" {
		return errors.New("opening encrypted files is not available on this system yet")
	}
	in, err := os.Open(fs.Arg(0)) // #nosec G304 -- the file the person asked to open
	if err != nil {
		return err
	}
	defer in.Close()
	dir := filepath.Dir(fs.Arg(0))
	if *outPath != "" {
		dir = filepath.Dir(*outPath)
	}
	tmp, err := os.CreateTemp(dir, ".dssone-open-*")
	if err != nil {
		return err
	}
	name, err := agent.OpenEncrypted(*socket, in, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	dest := *outPath
	if dest == "" {
		dest = strings.TrimSuffix(fs.Arg(0), filecrypt.Extension)
		if dest == fs.Arg(0) || filepath.Base(dest) == "" {
			dest = filepath.Join(dir, filepath.Base(name))
		}
	}
	if _, err := os.Lstat(dest); err == nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("%s already exists; choose another name with -o", dest)
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	fmt.Println(dest)
	return nil
}

// reorderFlags lets flags follow the file name.
func reorderFlags(args []string) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flags = append(flags, args[i])
			if !strings.Contains(args[i], "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		rest = append(rest, args[i])
	}
	return append(flags, rest...)
}
