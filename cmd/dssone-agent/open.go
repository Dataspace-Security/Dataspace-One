package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/openfile"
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
		dest, err := openfile.OpenFile(fs.Args(), *outPath, *socket, true)
		if err != nil {
			openfile.ShowError(err)
			return err
		}
		return openfile.Launch(dest)
	}
	dest, err := openfile.OpenFile(fs.Args(), *outPath, *socket, false)
	if err != nil {
		return err
	}
	fmt.Println(dest)
	return nil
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
