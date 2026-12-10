//go:build windows

package service

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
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

	// The service an agent from before the DSS One name registered
	// (DataspaceDLPAgent) goes first: two services would run two agents on
	// one data folder. The MSI removes it too (ServiceControl); this covers
	// the one-line installer and a re-run.
	if err := removeLegacyWith(m); err != nil {
		return err
	}

	// An existing agent service is taken over rather than refused: stopped,
	// pointed at this binary and data directory, and started again. There is
	// one service name, so this cannot leave two agents on one spool, and
	// refusing made the routes incompatible: an MSI pushed by IT onto a machine
	// first set up with the one-line installer failed and rolled back.
	s, err := m.OpenService(Name)
	if err == nil {
		if err := adopt(s, d); err != nil {
			s.Close()
			return err
		}
	} else {
		s, err = m.CreateService(Name, d.Executable, mgr.Config{
			DisplayName:  DisplayName,
			Description:  Description,
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
		}, d.Args()[1:]...)
		if err != nil {
			return fmt.Errorf("service: create %s: %w", Name, err)
		}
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

	// Best effort here: a protected legacy service is refused to an
	// administrator, and that must not stop this agent's own removal.
	_ = removeLegacyWith(m)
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

// adopt points an existing agent service at this definition. Stopping first
// matters twice over: the binary may be the file being replaced, and the
// running agent holds the data directory's instance lock.
func adopt(s *mgr.Service, d Definition) error {
	if status, err := s.Query(); err == nil && status.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err == nil {
			_ = waitFor(s, svc.Stopped)
		}
	}
	cfg, err := s.Config()
	if err != nil {
		return fmt.Errorf("service: read %s: %w", Name, err)
	}
	cfg.BinaryPathName = binaryPath(d)
	cfg.DisplayName = DisplayName
	cfg.Description = Description
	cfg.StartType = mgr.StartAutomatic
	cfg.ErrorControl = mgr.ErrorNormal
	if err := s.UpdateConfig(cfg); err != nil {
		return fmt.Errorf("service: update %s: %w", Name, err)
	}
	return nil
}

// binaryPath is the command line the service control manager runs, built the
// way mgr.CreateService builds it: every part escaped, so a path with a space
// is quoted (an unquoted one is the classic privilege-escalation defect).
func binaryPath(d Definition) string {
	parts := make([]string, 0, len(d.Args()))
	for _, a := range d.Args() {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func removeLegacy() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connect to the service control manager: %w "+
			"(run as Administrator)", err)
	}
	defer m.Disconnect()
	return removeLegacyWith(m)
}

// removeLegacyWith stops and deletes the DataspaceDLPAgent service, when
// there is one. A protected one (tamper protection on) refuses an
// administrator: only SYSTEM -- the MSI, whose custom actions and
// ServiceControl run as SYSTEM -- may remove it, and the error says so
// rather than leaving the old agent running beside a new one.
func removeLegacyWith(m *mgr.Mgr) error {
	s, err := m.OpenService(LegacyName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("service: the previous agent service %s is protected by tamper protection; "+
			"upgrade with the MSI (which runs as SYSTEM), or remove it first with this device's uninstall code", LegacyName)
	}
	if err != nil {
		return fmt.Errorf("service: open %s: %w", LegacyName, err)
	}
	defer s.Close()
	if status, err := s.Query(); err == nil && status.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("service: stop the previous agent service %s: %w", LegacyName, err)
		}
		if err := waitFor(s, svc.Stopped); err != nil {
			return err
		}
	}
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("service: delete the previous agent service %s: %w", LegacyName, err)
	}
	return nil
}
