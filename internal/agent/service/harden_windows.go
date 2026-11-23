//go:build windows

package service

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// # Verification status
//
// Never executed: there is no Windows machine here. It cross-compiles
// (GOOS=windows go build ./...), and the descriptors it writes are the pure,
// tested constants in harden.go. What is unproven is the effect on a real
// service control manager: that an elevated `sc stop` is refused, and that
// the release path lifts it. Those are the first things to check on a Windows
// machine.

// openService opens the agent's service with only the rights asked for. The
// mgr package's OpenService asks for SERVICE_ALL_ACCESS, which an administrator
// no longer holds once the service is hardened -- asking for less is what lets
// an administrator still read, start and signal it.
func openService(access uint32) (windows.Handle, func(), error) {
	m, err := mgr.Connect()
	if err != nil {
		return 0, nil, fmt.Errorf("service: connect to the service control manager: %w", err)
	}
	name, err := windows.UTF16PtrFromString(Name)
	if err != nil {
		m.Disconnect()
		return 0, nil, err
	}
	h, err := windows.OpenService(m.Handle, name, access)
	if err != nil {
		m.Disconnect()
		return 0, nil, fmt.Errorf("service: open %s: %w", Name, err)
	}
	return h, func() {
		_ = windows.CloseServiceHandle(h)
		m.Disconnect()
	}, nil
}

func harden(on bool) error {
	sddl := DefaultSDDL
	if on {
		sddl = HardenedSDDL
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("service: parse descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("service: descriptor has no DACL: %w", err)
	}
	h, done, err := openService(windows.WRITE_DAC | windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer done()
	if err := windows.SetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("service: set descriptor: %w", err)
	}
	if on {
		// Restart after a clean exit with a failure code too, not only after a
		// crash: `taskkill` on the agent is an exit, and it should come back.
		if m, err := mgr.Connect(); err == nil {
			if s, err := m.OpenService(Name); err == nil {
				_ = s.SetRecoveryActionsOnNonCrashFailures(true)
				s.Close()
			}
			m.Disconnect()
		}
	}
	return nil
}

func hardened() (bool, error) {
	h, done, err := openService(windows.READ_CONTROL)
	if err != nil {
		return false, err
	}
	defer done()
	sd, err := windows.GetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("service: read descriptor: %w", err)
	}
	return !AdminsCanStop(sd.String()), nil
}

// releaseWait bounds the wait for the agent to lift its hardening.
const releaseWait = 15 * time.Second

func requestRelease(dataDir, code string) error {
	// SYSTEM (the MSI's deferred custom action) holds WRITE_DAC, and so does
	// anyone while the service is not hardened. The code has already been
	// checked against the signed verifier on disk by the caller.
	if err := harden(false); err == nil {
		return nil
	} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}
	return askAgent(dataDir, code)
}

func releaseByAgent(dataDir, code string) error {
	// Only a hardened service proves anything: the agent lifting it is the
	// agent accepting the code. An unhardened one would read as released
	// whatever the agent made of the code.
	on, err := hardened()
	if err != nil {
		return err
	}
	if !on {
		return errors.New("service: the service is not hardened, so the running agent cannot confirm the code")
	}
	return askAgent(dataDir, code)
}

// askAgent leaves the code for the running agent, asks it to release its
// protection, and waits for the hardening to go.
func askAgent(dataDir, code string) error {
	if err := WriteReleaseRequest(dataDir, code); err != nil {
		return err
	}
	defer ClearReleaseRequest(dataDir)

	h, done, err := openService(windows.SERVICE_START | windows.SERVICE_QUERY_STATUS |
		windows.SERVICE_USER_DEFINED_CONTROL)
	if err != nil {
		return err
	}
	defer done()

	// The agent has to be running to answer. Administrators may start it.
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err == nil && st.CurrentState != windows.SERVICE_RUNNING {
		_ = windows.StartService(h, 0, nil)
		for deadline := time.Now().Add(releaseWait); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
			if err := windows.QueryServiceStatus(h, &st); err == nil && st.CurrentState == windows.SERVICE_RUNNING {
				break
			}
		}
	}
	if err := windows.ControlService(h, ReleaseControl, &st); err != nil {
		return fmt.Errorf("service: ask the agent to release its protection: %w", err)
	}
	for deadline := time.Now().Add(releaseWait); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		if on, err := hardened(); err == nil && !on {
			return nil
		}
	}
	return errors.New("service: the agent did not release its protection; the code was refused or the agent is not answering")
}
