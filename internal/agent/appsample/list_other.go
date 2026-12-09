//go:build !windows && !darwin

package appsample

import "context"

// Platform: Linux decides these opens in its fanotify gate instead
// (verdict.StartAppGate), so there is no sampler here.
func Platform() Lister { return noLister{} }

type noLister struct{}

func (noLister) OpenFiles(context.Context, func(string, bool) bool) ([]OpenFile, error) {
	return nil, ErrUnsupported
}
