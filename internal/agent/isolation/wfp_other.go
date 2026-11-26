//go:build !windows || !(amd64 || arm64)

package isolation

// openWFP: there is no Windows Filtering Platform here (or, on 32-bit
// Windows, no binding for its structures), so the Windows backend leaves the
// control path to every program and says so.
func openWFP() (wfpEngine, error) { return nil, ErrWFPUnavailable }
