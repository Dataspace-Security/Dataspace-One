//go:build !windows

package appcontrol

import (
	"context"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// syncNative: only Windows has AppLocker and WDAC.
func syncNative(context.Context, *NativeManager, *protocol.AppControlSettings) *protocol.NativePolicyStatus {
	return nil
}
