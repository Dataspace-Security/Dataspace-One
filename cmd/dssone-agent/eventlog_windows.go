//go:build windows

package main

import "golang.org/x/sys/windows/svc/eventlog"

// eventSource is the Application log source the agent reports under.
const eventSource = "DataspaceOneAgent"

// writeEventLog records an error in the Windows Application event log,
// registering the source the first time (the MSI's custom action runs as
// SYSTEM, which may). Best effort.
func writeEventLog(msg string) {
	_ = eventlog.InstallAsEventCreate(eventSource, eventlog.Error|eventlog.Warning|eventlog.Info)
	l, err := eventlog.Open(eventSource)
	if err != nil {
		return
	}
	defer l.Close()
	_ = l.Error(1001, msg)
}
