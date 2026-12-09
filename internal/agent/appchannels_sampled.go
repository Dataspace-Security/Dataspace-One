//go:build windows || darwin

package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/agent/appsample"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// runAppChannels on Windows and macOS samples the files Bluetooth senders,
// messaging apps, Remote Desktop clients and file-transfer clients hold
// open, and decides each one after the fact: the kernel shims that could
// hold the open are not signed or loaded, so nothing in user mode can stop
// the read. Every observation is MonitorOnly -- a Block is recorded as
// "would have blocked" and raises the incident the policy asks for.
func (a *Agent) runAppChannels(ctx context.Context, opt verdict.AppGateOptions) error {
	s := &appsample.Sampler{
		List:     appsample.Platform(),
		Channels: opt.Channels,
		Emit:     func(obs collector.Observation) { go a.handle(obs) },
		Log:      a.log,
	}
	return s.Run(ctx)
}
