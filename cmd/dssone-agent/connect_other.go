//go:build !linux && !darwin

package main

// Windows asks in DSSOneSetup.exe itself (cmd/dssone-setup).

func askConsoleUser(string, string) (string, error) { return "", errNoDesktop }
func tellConsoleUser(string, string) error          { return errNoDesktop }
func askSelf(string, string) (string, error)        { return "", errNoDesktop }
func tellSelf(string, string) error                 { return errNoDesktop }
func installAsAdmin(string) error                   { return errNoDesktop }
