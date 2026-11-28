//go:build !windows

package browserinstall

// DefaultEnv is this machine: files only. Machine management is a Windows
// question here (see Env.Managed).
func DefaultEnv() Env { return Env{Files: RootFS{}} }
