//go:build windows

package netctx

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// dnsSuffixes reads each adapter's connection-specific DNS suffix and its
// suffix search list from GetAdaptersAddresses. A domain-joined laptop on the
// office network carries the corporate suffix there; at home it does not.
func dnsSuffixes() []string {
	size := uint32(15 << 10)
	for range 3 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|
			windows.GAA_FLAG_SKIP_MULTICAST, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil
		}
		var out []string
		for a := first; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp {
				continue
			}
			if s := windows.UTF16PtrToString(a.DnsSuffix); s != "" {
				out = append(out, s)
			}
			for d := a.FirstDnsSuffix; d != nil; d = d.Next {
				if s := windows.UTF16ToString(d.String[:]); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	return nil
}
