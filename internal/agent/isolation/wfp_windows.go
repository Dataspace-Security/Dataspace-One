//go:build windows && (amd64 || arm64)

package isolation

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The filter engine through fwpuclnt.dll, bound by hand: golang.org/x/sys
// has no WFP calls, and the handful needed here do not justify another
// dependency. Structure layouts are fwpmtypes.h / fwptypes.h on a 64-bit
// target, checked by the size assertions below; 32-bit Windows gets
// wfp_other.go.

var (
	fwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procEngineOpen0             = fwpuclnt.NewProc("FwpmEngineOpen0")
	procEngineClose0            = fwpuclnt.NewProc("FwpmEngineClose0")
	procTransactionBegin0       = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procTransactionCommit0      = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procTransactionAbort0       = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procProviderAdd0            = fwpuclnt.NewProc("FwpmProviderAdd0")
	procProviderGetByKey0       = fwpuclnt.NewProc("FwpmProviderGetByKey0")
	procProviderDeleteByKey0    = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procSubLayerAdd0            = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procSubLayerGetByKey0       = fwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procSubLayerDeleteByKey0    = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFilterAdd0              = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFilterDeleteByKey0      = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFilterCreateEnumHandle0 = fwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFilterEnum0             = fwpuclnt.NewProc("FwpmFilterEnum0")
	procFilterDestroyEnumHandle = fwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procGetAppIDFromFileName0   = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFreeMemory0             = fwpuclnt.NewProc("FwpmFreeMemory0")
)

const (
	rpcCAuthnWinNT = 10 // RPC_C_AUTHN_WINNT

	fwpUint8        = 1     // FWP_UINT8
	fwpUint16       = 2     // FWP_UINT16
	fwpByteBlobType = 12    // FWP_BYTE_BLOB_TYPE
	fwpV4AddrMask   = 0x100 // FWP_V4_ADDR_MASK
	fwpV6AddrMask   = 0x101 // FWP_V6_ADDR_MASK

	fwpMatchEqual = 0 // FWP_MATCH_EQUAL

	fwpEFilterNotFound   = 0x80320003 // FWP_E_FILTER_NOT_FOUND
	fwpEProviderNotFound = 0x80320005 // FWP_E_PROVIDER_NOT_FOUND
	fwpESublayerNotFound = 0x80320007 // FWP_E_SUBLAYER_NOT_FOUND
)

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpByteBlob struct {
	size uint32
	data *uint8
}

// fwpValue0 is FWP_VALUE0 and FWP_CONDITION_VALUE0: a type and an 8-byte
// union holding a small integer or a pointer.
type fwpValue0 struct {
	typ   uint32
	value uintptr
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue fwpValue0
}

type fwpV4AddrAndMask struct {
	addr uint32 // host order
	mask uint32
}

type fwpV6AddrAndMask struct {
	addr         [16]uint8
	prefixLength uint8
}

type fwpmAction0 struct {
	typ        uint32
	filterType windows.GUID
}

type fwpmProvider0 struct {
	providerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerData fwpByteBlob
	serviceName  *uint16
}

type fwpmSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
}

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	_                   [4]byte      // the union below is 8-byte aligned
	providerContextKey  windows.GUID // union { UINT64 rawContext; GUID providerContextKey; }
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     fwpValue0
}

// Sizes from the SDK headers on a 64-bit target; a layout that drifts fails
// to compile.
var (
	_ [200 - unsafe.Sizeof(fwpmFilter0{})]byte
	_ [unsafe.Sizeof(fwpmFilter0{}) - 200]byte
	_ [40 - unsafe.Sizeof(fwpmFilterCondition0{})]byte
	_ [unsafe.Sizeof(fwpmFilterCondition0{}) - 40]byte
	_ [64 - unsafe.Sizeof(fwpmProvider0{})]byte
	_ [unsafe.Sizeof(fwpmProvider0{}) - 64]byte
	_ [72 - unsafe.Sizeof(fwpmSublayer0{})]byte
	_ [unsafe.Sizeof(fwpmSublayer0{}) - 72]byte
)

type wfpError struct {
	op   string
	code uintptr
}

func (e *wfpError) Error() string {
	return fmt.Sprintf("%s: 0x%08x (%v)", e.op, uint32(e.code), windows.Errno(e.code))
}

func call(op string, p *windows.LazyProc, args ...uintptr) error {
	r, _, _ := p.Call(args...)
	if r != 0 {
		return &wfpError{op: op, code: r}
	}
	return nil
}

func winGUID(g wfpGUID) windows.GUID {
	return windows.GUID{Data1: g.Data1, Data2: g.Data2, Data3: g.Data3, Data4: g.Data4}
}

type winWFP struct{ h windows.Handle }

// openWFP opens a session on the Base Filtering Engine. Not a dynamic
// session: everything added here is meant to outlive the process (wfp.go).
func openWFP() (wfpEngine, error) {
	if err := fwpuclnt.Load(); err != nil {
		return nil, fmt.Errorf("isolation: fwpuclnt.dll: %w", err)
	}
	var h windows.Handle
	if err := call("FwpmEngineOpen0", procEngineOpen0, 0, rpcCAuthnWinNT, 0, 0, uintptr(unsafe.Pointer(&h))); err != nil {
		return nil, fmt.Errorf("isolation: open the Windows Filtering Platform (is the Base Filtering Engine service running?): %w", err)
	}
	return &winWFP{h: h}, nil
}

func (w *winWFP) Close() error {
	return call("FwpmEngineClose0", procEngineClose0, uintptr(w.h))
}

func (w *winWFP) Begin() error {
	return call("FwpmTransactionBegin0", procTransactionBegin0, uintptr(w.h), 0)
}

func (w *winWFP) Commit() error {
	return call("FwpmTransactionCommit0", procTransactionCommit0, uintptr(w.h))
}

func (w *winWFP) Abort() error {
	return call("FwpmTransactionAbort0", procTransactionAbort0, uintptr(w.h))
}

func freeWFP(p unsafe.Pointer) {
	_, _, _ = procFreeMemory0.Call(uintptr(unsafe.Pointer(&p)))
}

func (w *winWFP) exists(op string, p *windows.LazyProc, key wfpGUID, notFound uintptr) (bool, error) {
	k := winGUID(key)
	var out unsafe.Pointer
	r, _, _ := p.Call(uintptr(w.h), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&out)))
	switch {
	case r == 0:
		if out != nil {
			freeWFP(out)
		}
		return true, nil
	case r == notFound:
		return false, nil
	}
	return false, &wfpError{op: op, code: r}
}

func (w *winWFP) ProviderExists() (bool, error) {
	return w.exists("FwpmProviderGetByKey0", procProviderGetByKey0, wfpProviderKey, fwpEProviderNotFound)
}

func (w *winWFP) SublayerExists() (bool, error) {
	return w.exists("FwpmSubLayerGetByKey0", procSubLayerGetByKey0, wfpSublayerKey, fwpESublayerNotFound)
}

func (w *winWFP) AddProvider() error {
	name, err := windows.UTF16PtrFromString(WFPProviderName)
	if err != nil {
		return err
	}
	p := &fwpmProvider0{providerKey: winGUID(wfpProviderKey), displayData: fwpmDisplayData0{name: name},
		flags: wfpFlagPersistent}
	err = call("FwpmProviderAdd0", procProviderAdd0, uintptr(w.h), uintptr(unsafe.Pointer(p)), 0)
	runtime.KeepAlive(p)
	return err
}

func (w *winWFP) AddSublayer() error {
	name, err := windows.UTF16PtrFromString(wfpSublayerName)
	if err != nil {
		return err
	}
	pk := winGUID(wfpProviderKey)
	s := &fwpmSublayer0{subLayerKey: winGUID(wfpSublayerKey), displayData: fwpmDisplayData0{name: name},
		flags: wfpFlagPersistent, providerKey: &pk, weight: wfpSublayerWeight}
	err = call("FwpmSubLayerAdd0", procSubLayerAdd0, uintptr(w.h), uintptr(unsafe.Pointer(s)), 0)
	runtime.KeepAlive(s)
	return err
}

func (w *winWFP) DeleteProvider() error {
	k := winGUID(wfpProviderKey)
	return call("FwpmProviderDeleteByKey0", procProviderDeleteByKey0, uintptr(w.h), uintptr(unsafe.Pointer(&k)))
}

func (w *winWFP) DeleteSublayer() error {
	k := winGUID(wfpSublayerKey)
	return call("FwpmSubLayerDeleteByKey0", procSubLayerDeleteByKey0, uintptr(w.h), uintptr(unsafe.Pointer(&k)))
}

func (w *winWFP) DeleteFilter(key wfpGUID) error {
	k := winGUID(key)
	err := call("FwpmFilterDeleteByKey0", procFilterDeleteByKey0, uintptr(w.h), uintptr(unsafe.Pointer(&k)))
	if e, ok := err.(*wfpError); ok && e.code == fwpEFilterNotFound {
		return nil
	}
	return err
}

// OurFilters enumerates every filter in every layer and keeps those whose
// provider is ours. No enumeration template, so no list of layers to keep up
// to date: a filter of ours is found in whatever layer an agent put it.
func (w *winWFP) OurFilters() ([]wfpGUID, error) {
	var eh windows.Handle
	if err := call("FwpmFilterCreateEnumHandle0", procFilterCreateEnumHandle0, uintptr(w.h), 0,
		uintptr(unsafe.Pointer(&eh))); err != nil {
		return nil, err
	}
	defer procFilterDestroyEnumHandle.Call(uintptr(w.h), uintptr(eh))
	ours := winGUID(wfpProviderKey)
	var keys []wfpGUID
	for {
		var entries unsafe.Pointer
		var n uint32
		if err := call("FwpmFilterEnum0", procFilterEnum0, uintptr(w.h), uintptr(eh), 256,
			uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&n))); err != nil {
			return nil, err
		}
		if n > 0 && entries != nil {
			for _, f := range unsafe.Slice((**fwpmFilter0)(entries), n) {
				if f != nil && f.providerKey != nil && *f.providerKey == ours {
					k := f.filterKey
					keys = append(keys, wfpGUID{Data1: k.Data1, Data2: k.Data2, Data3: k.Data3, Data4: k.Data4})
				}
			}
		}
		if entries != nil {
			freeWFP(entries)
		}
		if n < 256 {
			return keys, nil
		}
	}
}

// appID is FwpmGetAppIdFromFileName0 for path: the image's NT device path, as
// ALE_APP_ID compares it. The caller frees it with freeWFP.
func appID(path string) (*fwpByteBlob, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	if err := call("FwpmGetAppIdFromFileName0", procGetAppIDFromFileName0, uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&blob))); err != nil {
		return nil, fmt.Errorf("the agent's application id (%s): %w", path, err)
	}
	return blob, nil
}

func (w *winWFP) AddFilter(f wfpFilter) error {
	// Everything a condition points at is Go memory referenced through a
	// uintptr, which the collector does not follow: keep holds it until the
	// call returns.
	var keep []any
	conds := make([]fwpmFilterCondition0, len(f.Conditions))
	for i, c := range f.Conditions {
		conds[i] = fwpmFilterCondition0{fieldKey: winGUID(c.Field()), matchType: fwpMatchEqual}
		v := &conds[i].conditionValue
		switch c.Kind {
		case wfpCondProtocol:
			v.typ, v.value = fwpUint8, uintptr(c.Protocol)
		case wfpCondRemotePort:
			v.typ, v.value = fwpUint16, uintptr(c.Port)
		case wfpCondRemoteAddr:
			pfx := c.Addr.Masked()
			if pfx.Addr().Is4() {
				b := pfx.Addr().As4()
				m := &fwpV4AddrAndMask{addr: uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])}
				if bits := pfx.Bits(); bits > 0 {
					m.mask = ^uint32(0) << (32 - bits)
				}
				keep = append(keep, m)
				v.typ, v.value = fwpV4AddrMask, uintptr(unsafe.Pointer(m))
			} else {
				m := &fwpV6AddrAndMask{addr: pfx.Addr().As16(), prefixLength: uint8(pfx.Bits())}
				keep = append(keep, m)
				v.typ, v.value = fwpV6AddrMask, uintptr(unsafe.Pointer(m))
			}
		case wfpCondAppID:
			blob, err := appID(c.AppPath)
			if err != nil {
				return err
			}
			defer freeWFP(unsafe.Pointer(blob))
			v.typ, v.value = fwpByteBlobType, uintptr(unsafe.Pointer(blob))
		default:
			return fmt.Errorf("unknown condition kind %d", c.Kind)
		}
	}
	name, err := windows.UTF16PtrFromString(f.Name)
	if err != nil {
		return err
	}
	pk := winGUID(wfpProviderKey)
	flt := &fwpmFilter0{
		displayData:         fwpmDisplayData0{name: name},
		flags:               f.Flags,
		providerKey:         &pk,
		layerKey:            winGUID(f.Layer),
		subLayerKey:         winGUID(wfpSublayerKey),
		weight:              fwpValue0{typ: fwpUint8, value: uintptr(f.Weight)},
		numFilterConditions: uint32(len(conds)),
		action:              fwpmAction0{typ: f.Action},
	}
	if len(conds) > 0 {
		flt.filterCondition = &conds[0]
	}
	var id uint64
	err = call("FwpmFilterAdd0", procFilterAdd0, uintptr(w.h), uintptr(unsafe.Pointer(flt)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(flt)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(keep)
	return err
}
