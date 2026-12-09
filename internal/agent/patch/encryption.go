package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Disk encryption: status, recovery key escrow and (Windows) turning
// BitLocker on, for the server's "encryption" command (PRD 41).
//
//   - Windows: Get-BitLockerVolume (the BitLocker WMI provider manage-bde
//     itself uses) for each volume's protection, its key protector ids and
//     its recovery passwords; Add-BitLockerKeyProtector and Enable-BitLocker
//     with the TPM to turn it on.
//   - macOS: fdesetup status and haspersonalrecoverykey. FileVault shows a
//     personal recovery key only when it is created; when an MDM profile
//     escrows it (FDERecoveryKeyEscrow) the agent cannot read it, so the
//     answer says so instead of escrowing anything.
//   - Linux: lsblk finds LUKS devices and whether the root filesystem sits
//     on one; cryptsetup luksDump gives the header version and the key
//     slots in use. A LUKS passphrase can never be read back, so nothing is
//     escrowed.
//
// Secrets never leave this file in the clear: escrow seals them to the
// request's one-time public key before they go into the command result.

// cmdRunner runs a fixed program; tests replace it.
type cmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// EncryptionPlatform is the OS half.
type EncryptionPlatform interface {
	Name() string
	Status(ctx context.Context) ([]protocol.EncryptionVolume, error)
	// Secrets returns the readable recovery secrets, or a note saying why
	// there are none.
	Secrets(ctx context.Context) ([]protocol.EncryptionSecret, string, error)
	// AddRecoveryPassword adds a recovery password protector to the system
	// volume and returns it (Windows).
	AddRecoveryPassword(ctx context.Context) (protocol.EncryptionSecret, error)
	// EnableWithTPM turns encryption on for the system volume once
	// protectorID is on it (Windows).
	EnableWithTPM(ctx context.Context, protectorID string) error
}

// ErrEncryptionUnsupported: the step is not possible on this OS.
var ErrEncryptionUnsupported = errors.New("turning encryption on from the console is supported on Windows (BitLocker) only")

// HandleEncryption answers one encryption command.
func HandleEncryption(ctx context.Context, plat EncryptionPlatform, p protocol.EncryptionPayload) (protocol.EncryptionResult, error) {
	res := protocol.EncryptionResult{Platform: plat.Name()}
	seal := func(secrets []protocol.EncryptionSecret) error {
		if len(secrets) == 0 {
			return nil
		}
		raw, err := json.Marshal(secrets)
		if err != nil {
			return err
		}
		res.Sealed, err = protocol.SealTo(p.PublicKey, raw)
		return err
	}
	switch p.Step {
	case protocol.EncryptionEscrow:
		secrets, note, err := plat.Secrets(ctx)
		if err != nil {
			return res, err
		}
		res.Note = note
		if err := seal(secrets); err != nil {
			return res, err
		}
	case protocol.EncryptionEnablePrepare:
		s, err := plat.AddRecoveryPassword(ctx)
		if err != nil {
			return res, err
		}
		if err := seal([]protocol.EncryptionSecret{s}); err != nil {
			return res, err
		}
	case protocol.EncryptionEnableStart:
		if strings.TrimSpace(p.ProtectorID) == "" {
			return res, errors.New("no escrowed protector named; encryption was not turned on")
		}
		if err := plat.EnableWithTPM(ctx, p.ProtectorID); err != nil {
			return res, err
		}
		res.Started = true
	default:
		return res, fmt.Errorf("unknown encryption step %q", p.Step)
	}
	vols, err := plat.Status(ctx)
	if err == nil {
		res.Volumes = vols
	}
	return res, nil
}

// --- Windows: Get-BitLockerVolume ------------------------------------------

// BitLockerVolumesScript lists every BitLocker volume with its protectors
// and recovery passwords, as JSON.
const BitLockerVolumesScript = `Get-BitLockerVolume | ForEach-Object { [pscustomobject]@{ ` +
	`MountPoint=[string]$_.MountPoint; VolumeStatus=[string]$_.VolumeStatus; ProtectionStatus=[string]$_.ProtectionStatus; ` +
	`Protectors=@($_.KeyProtector | ForEach-Object { [pscustomobject]@{ Id=[string]$_.KeyProtectorId; ` +
	`Type=[string]$_.KeyProtectorType; Password=[string]$_.RecoveryPassword } }) } } | ConvertTo-Json -Depth 4 -Compress`

type blVolume struct {
	MountPoint       string `json:"MountPoint"`
	VolumeStatus     string `json:"VolumeStatus"`
	ProtectionStatus string `json:"ProtectionStatus"`
	Protectors       []struct {
		ID       string `json:"Id"`
		Type     string `json:"Type"`
		Password string `json:"Password"`
	} `json:"Protectors"`
}

// recoveryPassword is the 48-digit BitLocker recovery password shape.
var recoveryPassword = regexp.MustCompile(`^\d{6}(-\d{6}){7}$`)

// ParseBitLockerVolumes reads BitLockerVolumesScript's output.
func ParseBitLockerVolumes(out []byte) ([]protocol.EncryptionVolume, []protocol.EncryptionSecret, error) {
	out = []byte(strings.TrimSpace(string(out)))
	if len(out) == 0 {
		return nil, nil, nil
	}
	var vols []blVolume
	if out[0] == '[' {
		if err := json.Unmarshal(out, &vols); err != nil {
			return nil, nil, err
		}
	} else {
		var one blVolume
		if err := json.Unmarshal(out, &one); err != nil {
			return nil, nil, err
		}
		vols = []blVolume{one}
	}
	var status []protocol.EncryptionVolume
	var secrets []protocol.EncryptionSecret
	for _, v := range vols {
		ev := protocol.EncryptionVolume{Volume: v.MountPoint, Method: "bitlocker", Encrypted: "unknown"}
		switch {
		case v.VolumeStatus == "FullyEncrypted" && v.ProtectionStatus == "On":
			ev.Encrypted = protocol.DiskEncryptionOn
		case v.VolumeStatus == "FullyDecrypted":
			ev.Encrypted = protocol.DiskEncryptionOff
		case v.VolumeStatus != "":
			// Encrypting, decrypting, paused or protection suspended: the
			// key is as good as in the clear.
			ev.Encrypted = protocol.DiskEncryptionOff
		}
		for _, p := range v.Protectors {
			if p.ID == "" {
				continue
			}
			ev.Protectors = append(ev.Protectors, p.ID)
			if p.Type == "RecoveryPassword" && recoveryPassword.MatchString(p.Password) {
				secrets = append(secrets, protocol.EncryptionSecret{Kind: "bitlocker", Volume: v.MountPoint,
					ProtectorID: p.ID, Secret: p.Password})
			}
		}
		status = append(status, ev)
	}
	return status, secrets, nil
}

// bitLocker is the Windows platform; run is PowerShell.
type bitLocker struct{ run cmdRunner }

func (bitLocker) Name() string { return "windows" }

func (b bitLocker) volumes(ctx context.Context) ([]protocol.EncryptionVolume, []protocol.EncryptionSecret, error) {
	out, err := b.run(ctx, "powershell", BitLockerVolumesScript)
	if err != nil {
		return nil, nil, fmt.Errorf("Get-BitLockerVolume: %w", err)
	}
	return ParseBitLockerVolumes(out)
}

func (b bitLocker) Status(ctx context.Context) ([]protocol.EncryptionVolume, error) {
	v, _, err := b.volumes(ctx)
	return v, err
}

func (b bitLocker) Secrets(ctx context.Context) ([]protocol.EncryptionSecret, string, error) {
	_, s, err := b.volumes(ctx)
	if err == nil && len(s) == 0 {
		return nil, "no volume has a recovery password protector", nil
	}
	return s, "", err
}

func (b bitLocker) AddRecoveryPassword(ctx context.Context) (protocol.EncryptionSecret, error) {
	_, before, err := b.volumes(ctx)
	if err != nil {
		return protocol.EncryptionSecret{}, err
	}
	if _, err := b.run(ctx, "powershell", `Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -RecoveryPasswordProtector | Out-Null`); err != nil {
		return protocol.EncryptionSecret{}, fmt.Errorf("Add-BitLockerKeyProtector: %w", err)
	}
	_, after, err := b.volumes(ctx)
	if err != nil {
		return protocol.EncryptionSecret{}, err
	}
	known := map[string]bool{}
	for _, s := range before {
		known[s.ProtectorID] = true
	}
	for _, s := range after {
		if !known[s.ProtectorID] {
			return s, nil
		}
	}
	return protocol.EncryptionSecret{}, errors.New("the new recovery password protector was not found")
}

func (b bitLocker) EnableWithTPM(ctx context.Context, protectorID string) error {
	vols, _, err := b.volumes(ctx)
	if err != nil {
		return err
	}
	found := false
	for _, v := range vols {
		for _, p := range v.Protectors {
			if strings.EqualFold(p, protectorID) {
				found = true
			}
		}
	}
	if !found {
		// Never encrypt with a key the workspace does not hold.
		return fmt.Errorf("the escrowed protector %s is not on this machine; encryption was not turned on", protectorID)
	}
	_, err = b.run(ctx, "powershell",
		`Enable-BitLocker -MountPoint $env:SystemDrive -TpmProtector -EncryptionMethod XtsAes256 -UsedSpaceOnly -SkipHardwareTest | Out-Null`)
	if err != nil {
		return fmt.Errorf("Enable-BitLocker: %w", err)
	}
	return nil
}

// --- macOS: fdesetup ---------------------------------------------------------

// ParseFdesetupStatus reads `fdesetup status`.
func ParseFdesetupStatus(out string) string {
	switch {
	case strings.Contains(out, "FileVault is On"):
		return protocol.DiskEncryptionOn
	case strings.Contains(out, "FileVault is Off"):
		return protocol.DiskEncryptionOff
	}
	return "unknown"
}

type fileVault struct{ run cmdRunner }

func (fileVault) Name() string { return "macos" }

func (f fileVault) Status(ctx context.Context) ([]protocol.EncryptionVolume, error) {
	out, err := f.run(ctx, "/usr/bin/fdesetup", "status")
	if err != nil {
		return nil, fmt.Errorf("fdesetup status: %w", err)
	}
	v := protocol.EncryptionVolume{Volume: "/", Method: "filevault", Encrypted: ParseFdesetupStatus(string(out))}
	if prk, err := f.run(ctx, "/usr/bin/fdesetup", "haspersonalrecoverykey"); err == nil {
		has := strings.TrimSpace(string(prk)) == "true"
		v.HasPersonalKey = &has
	}
	return []protocol.EncryptionVolume{v}, nil
}

func (f fileVault) Secrets(ctx context.Context) ([]protocol.EncryptionSecret, string, error) {
	return nil, "FileVault shows a personal recovery key only when it is created; escrow it with the MDM " +
		"profile's FileVault recovery key escrow, which this agent cannot read", nil
}

func (fileVault) AddRecoveryPassword(context.Context) (protocol.EncryptionSecret, error) {
	return protocol.EncryptionSecret{}, ErrEncryptionUnsupported
}

func (fileVault) EnableWithTPM(context.Context, string) error { return ErrEncryptionUnsupported }

// --- Linux: LUKS -------------------------------------------------------------

type lsblkDev struct {
	Name       string     `json:"name"`
	Path       string     `json:"path"`
	Type       string     `json:"type"`
	FSType     *string    `json:"fstype"`
	Mountpoint *string    `json:"mountpoint"`
	Children   []lsblkDev `json:"children"`
}

// ParseLsblk returns the LUKS devices and whether / is on an opened one.
func ParseLsblk(out []byte) (luks []string, rootEncrypted, rootFound bool, err error) {
	var doc struct {
		Blockdevices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, false, false, err
	}
	var walk func(d lsblkDev, underCrypt bool)
	walk = func(d lsblkDev, underCrypt bool) {
		if d.FSType != nil && *d.FSType == "crypto_LUKS" {
			luks = append(luks, d.Path)
		}
		inCrypt := underCrypt || d.Type == "crypt"
		if d.Mountpoint != nil && *d.Mountpoint == "/" {
			rootFound, rootEncrypted = true, inCrypt
		}
		for _, c := range d.Children {
			walk(c, inCrypt)
		}
	}
	for _, d := range doc.Blockdevices {
		walk(d, false)
	}
	return luks, rootEncrypted, rootFound, nil
}

var (
	luksVersion = regexp.MustCompile(`(?m)^Version:\s*(\d+)`)
	luks1Slot   = regexp.MustCompile(`(?m)^Key Slot (\d+): ENABLED`)
	luks2Slot   = regexp.MustCompile(`(?m)^\s+(\d+): luks2`)
)

// ParseLuksDump reads `cryptsetup luksDump`: the header version and the
// key slots in use.
func ParseLuksDump(out string) (version int, slots []int) {
	if m := luksVersion.FindStringSubmatch(out); m != nil {
		version, _ = strconv.Atoi(m[1])
	}
	re := luks1Slot
	if version == 2 {
		re = luks2Slot
	}
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil {
			slots = append(slots, n)
		}
	}
	return version, slots
}

type luks struct{ run cmdRunner }

func (luks) Name() string { return "linux" }

func (l luks) Status(ctx context.Context) ([]protocol.EncryptionVolume, error) {
	out, err := l.run(ctx, "lsblk", "-J", "-o", "NAME,PATH,TYPE,FSTYPE,MOUNTPOINT")
	if err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	devs, rootEnc, rootFound, err := ParseLsblk(out)
	if err != nil {
		return nil, err
	}
	var vols []protocol.EncryptionVolume
	if rootFound {
		state := protocol.DiskEncryptionOff
		if rootEnc {
			state = protocol.DiskEncryptionOn
		}
		vols = append(vols, protocol.EncryptionVolume{Volume: "/", Method: "luks", Encrypted: state})
	}
	for _, d := range devs {
		v := protocol.EncryptionVolume{Volume: d, Method: "luks", Encrypted: protocol.DiskEncryptionOn}
		if dump, err := l.run(ctx, "cryptsetup", "luksDump", d); err == nil {
			v.LUKSVersion, v.KeySlots = ParseLuksDump(string(dump))
		}
		vols = append(vols, v)
	}
	return vols, nil
}

func (luks) Secrets(context.Context) ([]protocol.EncryptionSecret, string, error) {
	return nil, "a LUKS passphrase cannot be read back; the header version and key slots are reported instead", nil
}

func (luks) AddRecoveryPassword(context.Context) (protocol.EncryptionSecret, error) {
	return protocol.EncryptionSecret{}, ErrEncryptionUnsupported
}

func (luks) EnableWithTPM(context.Context, string) error { return ErrEncryptionUnsupported }

// NewEncryptionPlatform returns this OS's implementation with run as its
// command runner.
func NewEncryptionPlatform(goos string, run cmdRunner) EncryptionPlatform {
	switch goos {
	case "windows":
		return bitLocker{run: run}
	case "darwin":
		return fileVault{run: run}
	}
	return luks{run: run}
}
