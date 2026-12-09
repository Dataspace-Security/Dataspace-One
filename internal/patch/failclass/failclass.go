// Package failclass sorts a failed patch install into a family the operator
// can act on (PRD 22): the network, the disk, a missing dependency, a
// signature or hash refusal, the installer's own exit code, the user
// cancelling, a restart that is blocking it, and so on. It is shared by the
// agent, which classifies what it saw while it still has the error value,
// and the server, which classifies the text and exit code an older agent
// sends without a class.
//
// The family decides one thing on the server: whether the task is retried
// with backoff or goes straight to the dead-letter queue. A retry of a
// signature refusal or a missing dependency would fail the same way, so
// those are not retried; a network drop or a busy installer usually clears.
//
// Pure functions of text and numbers, so every rule is a table test.
package failclass

import (
	"strings"
)

// Class is one failure family. The strings are stored in patch_targets and
// shown in the console, so they never change meaning.
type Class string

const (
	Network       Class = "network"
	Disk          Class = "disk"
	Dependency    Class = "dependency"
	Signature     Class = "signature"
	ExitCode      Class = "exit_code"
	InstallerBusy Class = "installer_busy"
	UserCancelled Class = "user_cancelled"
	RebootBlocked Class = "reboot_blocked"
	NotApplicable Class = "not_applicable"
	PreScript     Class = "pre_script"
	HealthCheck   Class = "health_check"
	Policy        Class = "policy"
	Interrupted   Class = "interrupted"
	Unknown       Class = "unknown"
)

// All lists every class, in the order the console shows them.
var All = []Class{Network, Disk, Dependency, Signature, ExitCode, InstallerBusy, UserCancelled,
	RebootBlocked, NotApplicable, PreScript, HealthCheck, Policy, Interrupted, Unknown}

// Valid reports whether s names a class. A device may send only these.
func Valid(s string) bool {
	for _, c := range All {
		if string(c) == s {
			return true
		}
	}
	return false
}

// Retryable reports whether a task that failed this way is worth another
// attempt after a backoff. Not retried: the same signed bytes will fail the
// same signature check again; a dependency stays missing until someone
// deploys it; a pre-install script that refused will refuse again; a health
// check failed after the install changed the machine; a policy refusal is a
// decision; not-applicable is an answer. Interrupted installs are held for a
// person (the existing retry hold), never retried on their own.
func (c Class) Retryable() bool {
	switch c {
	case Signature, Dependency, PreScript, HealthCheck, Policy, NotApplicable, Interrupted:
		return false
	}
	return true
}

// Label is the class in a sentence.
func (c Class) Label() string {
	switch c {
	case Network:
		return "Network"
	case Disk:
		return "Disk space"
	case Dependency:
		return "Missing dependency"
	case Signature:
		return "Signature or hash"
	case ExitCode:
		return "Installer exit code"
	case InstallerBusy:
		return "Installer busy"
	case UserCancelled:
		return "Cancelled by the user"
	case RebootBlocked:
		return "Restart blocking"
	case NotApplicable:
		return "Not applicable"
	case PreScript:
		return "Pre-install script"
	case HealthCheck:
		return "Health check"
	case Policy:
		return "Blocked by policy"
	case Interrupted:
		return "Interrupted"
	}
	return "Unknown"
}

// Windows and installer codes with a known family. Compared as uint32 so an
// HRESULT reported as a negative int matches too.
var codeClass = map[uint32]Class{
	1602:       UserCancelled, // ERROR_INSTALL_USEREXIT
	0x800704C7: UserCancelled, // ERROR_CANCELLED
	1618:       InstallerBusy, // ERROR_INSTALL_ALREADY_RUNNING
	0x80240016: InstallerBusy, // WU_E_INSTALL_NOT_ALLOWED
	0x8024001E: InstallerBusy, // WU_E_SERVICE_STOP
	0x800F0902: InstallerBusy, // CBS_E_BUSY
	0x80070BC9: RebootBlocked, // ERROR_FAIL_REBOOT_REQUIRED
	1641:       RebootBlocked, // the installer started a restart itself
	0x80070070: Disk,          // ERROR_DISK_FULL
	112:        Disk,          // ERROR_DISK_FULL as a Win32 code
	0x800F0922: Disk,          // CBS_E_INSTALLERS_FAILED: System Reserved space
	0x8024200D: Dependency,    // WU_E_UH_NEEDANOTHERDOWNLOAD
	0x800F0823: Dependency,    // CBS_E_NEW_SERVICING_STACK_REQUIRED
	0x800F081F: Dependency,    // CBS_E_SOURCE_MISSING
	0x800F0831: Dependency,    // CBS_E_STORE_CORRUPTION (baseline missing)
	1638:       Dependency,    // ERROR_PRODUCT_VERSION: another version present
	0x80240017: NotApplicable, // WU_E_NOT_APPLICABLE
	0x800F081E: NotApplicable, // CBS_E_NOT_APPLICABLE
	0x80072EE2: Network,       // WININET timeout
	0x80072EE7: Network,       // name not resolved
	0x80072EFD: Network,       // cannot connect
	0x80072F8F: Network,       // TLS / clock
	0x80244022: Network,       // WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL
	0x80096010: Signature,     // TRUST_E_BAD_DIGEST
	0x800B0100: Signature,     // TRUST_E_NOSIGNATURE
	0x800B0109: Signature,     // CERT_E_UNTRUSTEDROOT
	0x80092004: Signature,     // CRYPT_E_NOT_FOUND
}

// Text patterns, checked in order: the first family whose pattern appears
// in the lower-cased detail wins. More specific families come first (a
// "signature" mention inside a network error message is rare; a hash
// mismatch reported by a download is a signature failure, not a network
// one).
var textClass = []struct {
	c    Class
	pats []string
}{
	{Interrupted, []string{"the agent stopped while this install was running"}},
	{PreScript, []string{"pre-install script", "pre_script"}},
	{HealthCheck, []string{"health_check_failed"}},
	{Policy, []string{"is blocked", "blocked by policy", "not authorize", "halted"}},
	{Signature, []string{"signature", "does not match the signed", "possible tampering", "hash mismatch",
		"sha256 mismatch", "verify ticket", "untrusted", "gpg", "notariz", "codesign"}},
	{NotApplicable, []string{"not applicable"}},
	{Dependency, []string{"dependency", "dependencies", "depends:", "prerequisite", "unmet", "requires ",
		"servicing stack", "conflicts with", "another version of this product"}},
	{Disk, []string{"no space", "disk full", "not enough disk", "enospc", "free space", "read-only file system", "quota"}},
	{UserCancelled, []string{"cancelled by the user", "canceled by the user", "user cancel", "user exit", "user declined"}},
	{InstallerBusy, []string{"installer busy", "already running", "dpkg was interrupted", "could not get lock",
		"lock-frontend", "another installation", "servicing operation is in progress", "yum lock", "rpm lock"}},
	{RebootBlocked, []string{"restart pending", "reboot pending", "must restart", "reboot required to", "restart required to"}},
	{Network, []string{"timeout", "timed out", "connection refused", "connection reset", "no such host",
		"network is unreachable", "tls handshake", "eof", "download stalled", "temporary failure in name resolution",
		"could not resolve", "server answered 5", "i/o timeout", "dial tcp"}},
}

// Classify picks the family of a failure from what the device said. The
// agent's own class, when it sent a valid one, wins: it saw the error value.
func Classify(agentClass, detail string, exitCode int) Class {
	if agentClass != "" && Valid(agentClass) {
		return Class(agentClass)
	}
	d := strings.ToLower(detail)
	for _, tc := range textClass[:4] {
		// Interrupted, pre-script, health check and policy are the agent's
		// own words; they beat whatever exit code came with them.
		for _, p := range tc.pats {
			if strings.Contains(d, p) {
				return tc.c
			}
		}
	}
	if exitCode != 0 {
		if c, ok := codeClass[uint32(exitCode)]; ok { // #nosec G115 -- the low 32 bits are the code
			return c
		}
	}
	for _, tc := range textClass[4:] {
		for _, p := range tc.pats {
			if strings.Contains(d, p) {
				return tc.c
			}
		}
	}
	if exitCode != 0 {
		return ExitCode
	}
	return Unknown
}
