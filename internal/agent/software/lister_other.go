//go:build !windows

package software

// DefaultLister reports nothing on a platform this product does not yet
// enumerate installed software on. Not an error: this agent's portable
// collectors already run on macOS and Linux for other channels (the release
// script builds for both, per docs/ROADMAP.md), and a nil-shaped software
// inventory on those platforms is honest -- the capability is not built there
// yet, which is different from the collection having failed.
func DefaultLister() Lister { return noopLister{} }

type noopLister struct{}

func (noopLister) List() ([]Item, error) { return nil, nil }
