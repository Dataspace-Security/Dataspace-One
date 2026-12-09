//go:build !linux && !darwin && !windows

package printgate

// Platform: no spooler the gate knows here.
func Platform(string) (Spooler, error) { return nil, ErrNoSpooler }
