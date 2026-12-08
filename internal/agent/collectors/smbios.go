package collectors

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// smbiosSystemUUID reads the system UUID (structure type 1, offset 8) from a
// raw SMBIOS table as Windows' GetSystemFirmwareTable('RSMB') returns it: an
// 8-byte header (calling method, major, minor, DMI revision, table length)
// and then the structures. From SMBIOS 2.6 the first three UUID fields are
// little-endian. Empty when there is no type 1 structure or the table is cut.
func smbiosSystemUUID(raw []byte) string {
	if len(raw) < 8 {
		return ""
	}
	major, minor := raw[1], raw[2]
	n := int(binary.LittleEndian.Uint32(raw[4:8]))
	table := raw[8:]
	if n < len(table) {
		table = table[:n]
	}
	for i := 0; i+4 <= len(table); {
		typ, length := table[i], int(table[i+1])
		if length < 4 || i+length > len(table) {
			return ""
		}
		if typ == 1 && length >= 0x18 {
			u := table[i+8 : i+24]
			if major > 2 || (major == 2 && minor >= 6) {
				return fmt.Sprintf("%08x-%04x-%04x-%x-%x",
					binary.LittleEndian.Uint32(u[0:4]), binary.LittleEndian.Uint16(u[4:6]),
					binary.LittleEndian.Uint16(u[6:8]), u[8:10], u[10:16])
			}
			return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
		}
		if typ == 127 { // end of table
			return ""
		}
		// Skip the formatted area, then the string set ending in two NULs.
		j := i + length
		for j+1 < len(table) && !(table[j] == 0 && table[j+1] == 0) {
			j++
		}
		i = j + 2
	}
	return ""
}

// normalHardwareUUID drops the placeholder UUIDs some firmware reports for
// every board, which would make every such machine the same device.
func normalHardwareUUID(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	switch strings.ReplaceAll(u, "-", "") {
	case "", "00000000000000000000000000000000", "ffffffffffffffffffffffffffffffff",
		"03000200040005000006000700080009": // a common unprogrammed AMI default
		return ""
	}
	return u
}
