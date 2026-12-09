package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
)

// VDIMachineID is the identity of a desktop in a VDI pool (PRD 32): its pool
// and its slot (the hostname the broker gives it). A non-persistent desktop
// is a new VM every session -- new disk, often a new hardware UUID -- and the
// machine's own id would make it a new device at every login. The pool and
// slot stay, so every session lands on the same device row (the server keys
// enrolment on tenant and machine id).
func VDIMachineID(pool, hostname string) string {
	sum := sha256.Sum256([]byte("dataspace-dlp:vdi:" + strings.ToLower(strings.TrimSpace(pool)) + "|" +
		strings.ToLower(strings.TrimSpace(hostname))))
	return hex.EncodeToString(sum[:])
}

// cloudVendors are DMI system vendor or product strings that mean a public
// cloud's VM. Matched as prefixes, case-insensitively.
var cloudVendors = []string{
	"amazon ec2", "google compute engine", "google", "openstack", "digitalocean",
	"alibaba cloud", "oraclecloud", "oracle cloud", "hetzner", "linode", "scaleway",
}

// azureAssetTag is the chassis asset tag every Azure VM carries.
const azureAssetTag = "7783-7084-3265-9085-8269-3286-77"

// IsCloudInstance reports whether this machine is a public cloud VM, from
// the firmware's own description of itself. Linux only for now (the DMI
// files); elsewhere the installer's -instance-kind cloud says so.
func IsCloudInstance() bool {
	read := func(name string) string {
		b, err := os.ReadFile("/sys/class/dmi/id/" + name)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(string(b)))
	}
	if read("chassis_asset_tag") == azureAssetTag {
		return true
	}
	for _, v := range []string{read("sys_vendor"), read("product_name"), read("bios_vendor")} {
		for _, c := range cloudVendors {
			if v != "" && strings.HasPrefix(v, c) {
				return true
			}
		}
	}
	return false
}
