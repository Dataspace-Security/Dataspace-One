//go:build !darwin

package appcontrol

import "context"

// StreamExecs: only macOS has eslogger.
func StreamExecs(context.Context, func(Proc)) bool { return false }
