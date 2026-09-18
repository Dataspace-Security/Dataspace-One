//go:build windows

package service

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Registering the agent with the Windows service control manager.
//
// # Verification status
//
// Never executed. This is the path the MSI's custom action takes, so it is the
// most consequential unrun code in the repository after the cfgmgr32 walk -- an
// installer that reports success and registers nothing leaves a bank with a
// fleet of machines it believes are protected. It compiles and vets for both
// Windows architectures on every `make lint`, which proves the API is used
// correctly and nothing about whether it works. See
// docs/AGENT.md#verification-status.
//
// What is written down rather than discovered:
//
//   - StartType is automatic and the recovery actions restart on every failure.
//     A security agent that stopped once and stayed down is a machine with no
//     protection and no signal that it has none.
//   - The service runs as LocalSystem, which is what lets it read the files of
//     the user it is watching and attach the kernel shim. Running it as a user
//     account would make it invisible to exactly the activity it exists to see.
//   - The binary path ends up quoted, which matters more than it looks: an
//     unquoted service path containing a space is the classic Windows
//     privilege-escalation defect, because the SCM tries each prefix in turn and
//     C:\Program Files\... lets anyone who can write C:\Program.exe run code as
//     LocalSystem. Credit where it is due -- mgr.CreateService builds the path
//     through syscall.EscapeArg, so this is x/sys being careful rather than us.
//     Worth stating because the obvious "improvement" is to build the path by
//     hand to add a flag, and that reintroduces it.

// startTimeout bounds the wait for the service to actually reach Running.
//
// Returning as soon as Start() is accepted would report success for a service
// that then failed to start, which is the same lie the installer exists to
// avoid telling.
const startTimeout = 30 * time.Second

func install(d Definition) error {
	if err := d.Validate(); err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service control manager: %w "+
			"(run as Administrator)", err)
	}
	defer m.Disconnect()

	// Refuse rather than silently adopt an existing service: a second install
	// over the top of a running one with a different binary path is how two
	// agents end up fighting over the same spool.
	if existing, err := m.OpenService(Name); err == nil {
		existing.Close()
		return fmt.Errorf("service: %s is already installed; uninstall it first", Name)
	}

	s, err := m.CreateService(Name, d.Executable, mgr.Config{
		DisplayName:  "Dataspace DLP Agent",
		Description:  Description,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
	}, d.Args()[1:]...)
	if err != nil {
		return fmt.Errorf("service: create %s: %w", Name, err)
	}
	defer s.Close()

	// Restart on every failure, for ever. The third value is what applies after
	// the first two, and leaving it at "take no action" is how an agent that
	// crashes three times is gone until somebody notices.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, uint32((24 * time.Hour).Seconds())); err != nil {
		// Not fatal: the service is installed and will run. An operator should
		// know the restart policy did not take, not lose the installation.
		return fmt.Errorf("service: %s installed but its restart policy could not "+
			"be set: %w", Name, err)
	}

	if err := s.Start(); err != nil {
		return fmt.Errorf("service: start %s: %w", Name, err)
	}
	return waitFor(s, svc.Running)
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service control manager: %w "+
			"(run as Administrator)", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	if err != nil {
		return nil // not installed, which is the state the caller wanted
	}
	defer s.Close()

	// A stop request on a service that is already stopped is an error, and not
	// one worth failing an uninstall over.
	if status, err := s.Control(svc.Stop); err == nil {
		_ = status
		_ = waitFor(s, svc.Stopped)
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("service: delete %s: %w", Name, err)
	}
	return nil
}

// waitFor polls until the service reaches a state or the timeout expires.
func waitFor(s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(startTimeout)
	for time.Now().Before(deadline) {
		status, err := s.Query()
		if err != nil {
			return fmt.Errorf("service: query %s: %w", Name, err)
		}
		if status.State == want {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("service: %s did not reach the expected state within %s",
		Name, startTimeout)
}
