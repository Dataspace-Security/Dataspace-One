//go:build windows

package collectors

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Resolving a drive letter to the USB device behind it.
//
// # Verification status
//
// This is the least-verified code in the repository and it is worth saying so
// before anything else. Every other Windows collector here uses a wrapper that
// golang.org/x/sys already provides and that Microsoft documents heavily;
// cfgmgr32's parent walk is not in the pinned x/sys, so the two calls below are
// declared by hand. They compile and vet for windows/amd64 and windows/386 on
// every `make lint` and have never been executed -- see
// docs/AGENT.md#verification-status.
//
// The failure mode is bounded by design: every path returns an empty identity
// rather than an error, the caller treats a device it cannot identify as a
// device with no identity, and the volume serial the collector already read is
// unaffected. A bug here costs a vendor id, not a collector.
//
// # Why the walk is necessary
//
// Windows models a removable drive as a stack. The volume sits on a disk, the
// disk on a USB mass-storage function, and only that last one carries the vendor
// and product ids. The disk's own instance id is a USBSTOR entry --
// `USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer&...` -- which has a vendor *name* and no
// vendor id, and a name is not something a policy can be written against: two
// vendors ship "Generic".
//
//	\\.\E:  --DeviceIoControl-->  physical disk number
//	        --SetupDi over disks-->  USBSTOR\Disk&Ven_...\...
//	        --CM_Get_Parent-->  USB\VID_0781&PID_5583\4C530001...

var (
	cfgmgr32             = windows.NewLazySystemDLL("cfgmgr32.dll")
	procCMGetParent      = cfgmgr32.NewProc("CM_Get_Parent")
	procCMGetDeviceIDW   = cfgmgr32.NewProc("CM_Get_Device_IDW")
	guidDevInterfaceDisk = windows.GUID{
		Data1: 0x53f56307, Data2: 0xb6bf, Data3: 0x11d0,
		Data4: [8]byte{0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b},
	}
)

const (
	ioctlStorageGetDeviceNumber = 0x2D1080
	// maxDeviceID is MAX_DEVICE_ID_LEN from cfgmgr32.h.
	maxDeviceID = 200
)

// storageDeviceNumber is STORAGE_DEVICE_NUMBER.
type storageDeviceNumber struct {
	DeviceType      uint32
	DeviceNumber    uint32
	PartitionNumber uint32
}

// usbIdentity returns the vendor, product and hardware serial behind a drive
// letter, or a zero identity when any step fails.
func usbIdentity(letter string) USBIdentity {
	disk, ok := physicalDiskNumber(letter)
	if !ok {
		return USBIdentity{}
	}
	instance, ok := usbInstanceForDisk(disk)
	if !ok {
		return USBIdentity{}
	}
	return ParseDeviceInstanceID(instance)
}

// physicalDiskNumber asks the volume which disk it lives on.
func physicalDiskNumber(letter string) (uint32, bool) {
	// The volume device, not the filesystem: no read access is requested, so
	// this does not need the elevation that opening a raw disk would.
	name, err := windows.UTF16PtrFromString(`\\.\` + letter)
	if err != nil {
		return 0, false
	}
	handle, err := windows.CreateFile(name, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(handle)

	var number storageDeviceNumber
	var returned uint32
	if err := windows.DeviceIoControl(handle, ioctlStorageGetDeviceNumber,
		nil, 0,
		(*byte)(unsafe.Pointer(&number)), uint32(unsafe.Sizeof(number)),
		&returned, nil); err != nil {
		return 0, false
	}
	return number.DeviceNumber, true
}

// usbInstanceForDisk finds the disk with this number and returns its parent's
// device instance id.
func usbInstanceForDisk(disk uint32) (string, bool) {
	guid := guidDevInterfaceDisk
	set, err := windows.SetupDiGetClassDevsEx(&guid, "", 0,
		windows.DIGCF_PRESENT|windows.DIGCF_DEVICEINTERFACE, 0, "")
	if err != nil {
		return "", false
	}
	defer windows.SetupDiDestroyDeviceInfoList(set)

	for index := 0; ; index++ {
		info, err := windows.SetupDiEnumDeviceInfo(set, index)
		if err != nil {
			return "", false // enumeration finished without a match
		}
		id, err := windows.SetupDiGetDeviceInstanceId(set, info)
		if err != nil {
			continue
		}
		if !diskIsNumber(id, disk) {
			continue
		}
		parent, ok := deviceParentID(info.DevInst)
		if !ok {
			return "", false
		}
		return parent, true
	}
}

// diskIsNumber reports whether a disk device instance corresponds to a physical
// disk number.
//
// Done by opening the disk's own interface path and asking it the same question
// the volume was asked, because there is no property on the device node that
// carries the number. Matching on the instance id text instead would be
// guessing at a format Microsoft does not document as stable.
func diskIsNumber(instanceID string, disk uint32) bool {
	paths, err := windows.CM_Get_Device_Interface_List(instanceID,
		&guidDevInterfaceDisk, 0)
	if err != nil || len(paths) == 0 {
		return false
	}
	name, err := windows.UTF16PtrFromString(paths[0])
	if err != nil {
		return false
	}
	handle, err := windows.CreateFile(name, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)

	var number storageDeviceNumber
	var returned uint32
	if err := windows.DeviceIoControl(handle, ioctlStorageGetDeviceNumber,
		nil, 0,
		(*byte)(unsafe.Pointer(&number)), uint32(unsafe.Sizeof(number)),
		&returned, nil); err != nil {
		return false
	}
	return number.DeviceNumber == disk
}

// deviceParentID walks one step up the device tree.
//
// CM_Get_Parent and CM_Get_Device_IDW are declared by hand because the pinned
// golang.org/x/sys does not wrap them. Both return a CONFIGRET, where zero is
// CR_SUCCESS; neither sets the last error, so the return value is the only
// signal and it is checked rather than ignored.
func deviceParentID(devInst windows.DEVINST) (string, bool) {
	var parent windows.DEVINST
	ret, _, _ := procCMGetParent.Call(
		uintptr(unsafe.Pointer(&parent)), uintptr(devInst), 0)
	if ret != 0 {
		return "", false
	}

	buf := make([]uint16, maxDeviceID+1)
	ret, _, _ = procCMGetDeviceIDW.Call(
		uintptr(parent),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0)
	if ret != 0 {
		return "", false
	}
	return windows.UTF16ToString(buf), true
}
