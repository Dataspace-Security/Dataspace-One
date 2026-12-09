package isolation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// goos is the platform the Manager picks a backend for.
var goos = runtime.GOOS

// Runner runs one command with optional standard input and returns its
// combined output. Every backend writes the firewall through one of these,
// so a test hands in a fake and nothing on the machine running the tests
// is touched.
type Runner func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error)

// ExecRunner is the real Runner.
func ExecRunner(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed firewall tools with arguments the backend builds
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// Backend writes and removes the isolation rules on one platform.
type Backend interface {
	// Name is what the report calls it: "nftables", "iptables",
	// "windows-firewall", "pf".
	Name() string
	// Apply replaces whatever isolation rules are in place with plan's.
	// Calling it again with a new plan is how addresses are refreshed.
	Apply(ctx context.Context, plan Plan) error
	// Remove takes every isolation rule out. Removing rules that are not
	// there is not an error.
	Remove(ctx context.Context) error
	// Scope says which programs the last successful Apply let reach the
	// plan's AgentOnly destinations (the control plane and its proxy): one
	// of the protocol.IsolationScope values. A backend that cannot single
	// out the agent says so here rather than quietly opening them to all.
	Scope() string
}

// ErrUnsupported means this operating system has no isolation backend.
var ErrUnsupported = errors.New("isolation: not supported on this operating system")

// LookPath reports whether a program is installed; exec.LookPath, or a fake.
type LookPath func(name string) bool

// DefaultLookPath is exec.LookPath.
func DefaultLookPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// NewBackend picks the backend for goos. On Linux that is nftables when the
// nft tool is installed and iptables otherwise. state is where the pf
// backend keeps the token pf -E returned; nil keeps it in memory.
func NewBackend(goos string, run Runner, look LookPath, state TokenStore) (Backend, error) {
	if run == nil {
		run = ExecRunner
	}
	if look == nil {
		look = DefaultLookPath
	}
	switch goos {
	case "linux":
		if look("nft") {
			return &nftBackend{run: run}, nil
		}
		if look("iptables") {
			return &iptablesBackend{run: run, v6: look("ip6tables")}, nil
		}
		return nil, errors.New("isolation: neither nft nor iptables is installed")
	case "windows":
		return &windowsBackend{run: run}, nil
	case "darwin":
		if state == nil {
			state = &memTokens{}
		}
		return &pfBackend{run: run, tokens: state}, nil
	}
	return nil, ErrUnsupported
}

// RemoveAll takes out every isolation rule any backend for goos could have
// written, whatever the agent's state says. For uninstall, and for a state
// file that no longer verifies. Best effort: it tries everything and returns
// the errors joined.
func RemoveAll(ctx context.Context, goos string, run Runner, look LookPath, state TokenStore) error {
	if run == nil {
		run = ExecRunner
	}
	if look == nil {
		look = DefaultLookPath
	}
	var errs []error
	switch goos {
	case "linux":
		if look("nft") {
			errs = append(errs, (&nftBackend{run: run}).Remove(ctx))
		}
		if look("iptables") {
			errs = append(errs, (&iptablesBackend{run: run, v6: look("ip6tables")}).Remove(ctx))
		}
	case "windows":
		errs = append(errs, (&windowsBackend{run: run}).Remove(ctx))
	case "darwin":
		if state == nil {
			state = &memTokens{}
		}
		errs = append(errs, (&pfBackend{run: run, tokens: state}).Remove(ctx))
	default:
		return nil
	}
	return errors.Join(errs...)
}

// TokenStore keeps pf's enable token across restarts.
type TokenStore interface {
	PFToken() string
	SetPFToken(string)
}

type memTokens struct{ t string }

func (m *memTokens) PFToken() string     { return m.t }
func (m *memTokens) SetPFToken(t string) { m.t = t }
