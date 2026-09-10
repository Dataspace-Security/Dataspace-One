//go:build !windows

package main

import (
	"os/exec"
	"strings"
)

func osVersion() string {
	// Best effort and non-fatal: this is fleet reporting, not a gate.
	out, err := exec.Command("uname", "-r").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
