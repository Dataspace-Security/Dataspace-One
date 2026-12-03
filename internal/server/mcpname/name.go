// Package mcpname checks a process name a workspace listed as an MCP server.
// It does not read a tool-call argument.
package mcpname

import (
	"errors"
	"strings"
)

// Name returns the process file name. A path is refused.
func Name(raw string) (string, error) {
	n := strings.TrimSpace(raw)
	if n == "" || len(n) > 128 || strings.ContainsAny(n, "/\\\r\n\x00*?") || n == "." || n == ".." {
		return "", errors.New("mcpname: give the process file name, not a path")
	}
	return n, nil
}

// Base is the file name of a process path an event reported.
func Base(reported string) string {
	reported = strings.TrimSpace(reported)
	if i := strings.LastIndexAny(reported, `/\`); i >= 0 {
		reported = reported[i+1:]
	}
	return reported
}

// Listed reports whether base matches one listed name, ignoring case.
func Listed(base string, names []string) bool {
	if base == "" {
		return false
	}
	for _, name := range names {
		if strings.EqualFold(name, base) {
			return true
		}
	}
	return false
}
