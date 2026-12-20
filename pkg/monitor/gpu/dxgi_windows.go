package gpu

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var createDXGIFactory1 = windows.NewLazySystemDLL("dxgi.dll").NewProc("CreateDXGIFactory1")

// Only the methods used here are named. Slot offsets follow dxgi.h,
// including IUnknown and IDXGIObject in both interface vtables.
type dxgiFactory struct {
	methods *struct {
		_             [2]uintptr
		release       uintptr
		_             [9]uintptr
		enumAdapters1 uintptr
	}
}

type dxgiAdapter struct {
	methods *struct {
		_        [2]uintptr
		release  uintptr
		_        [7]uintptr
		getDesc1 uintptr
	}
}

type adapterDescription struct {
	description                                                     [128]uint16
	vendorID, deviceID, subsystemID, revision                       uint32
	dedicatedVideoMemory, dedicatedSystemMemory, sharedSystemMemory uintptr
	luid                                                            windows.LUID
	flags                                                           uint32
}

// Enumerate a fresh DXGI snapshot for each probe, so hot-plugged adapters
// appear on the next host refresh and no COM references outlive a probe.
func displayAdapters() ([]displayAdapter, error) {
	if err := createDXGIFactory1.Find(); err != nil {
		return nil, err
	}
	iid := windows.GUID{Data1: 0x770aae78, Data2: 0xf26f, Data3: 0x4dba, Data4: [8]byte{0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var factory *dxgiFactory
	hr, _, _ := createDXGIFactory1.Call(uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&factory)))
	if hr != 0 {
		return nil, fmt.Errorf("CreateDXGIFactory1: HRESULT %#x", hr)
	}
	defer syscall.SyscallN(factory.methods.release, uintptr(unsafe.Pointer(factory)))

	const dxgiErrorNotFound = 0x887a0002
	const dxgiAdapterFlagSoftware = 2
	var adapters []displayAdapter
	for index := uintptr(0); ; index++ {
		var adapter *dxgiAdapter
		hr, _, _ = syscall.SyscallN(factory.methods.enumAdapters1, uintptr(unsafe.Pointer(factory)), index, uintptr(unsafe.Pointer(&adapter)))
		if uint32(hr) == dxgiErrorNotFound {
			break
		}
		if hr != 0 {
			return nil, fmt.Errorf("EnumAdapters1: HRESULT %#x", hr)
		}
		var desc adapterDescription
		hr, _, _ = syscall.SyscallN(adapter.methods.getDesc1, uintptr(unsafe.Pointer(adapter)), uintptr(unsafe.Pointer(&desc)))
		syscall.SyscallN(adapter.methods.release, uintptr(unsafe.Pointer(adapter)))
		if hr != 0 {
			return nil, fmt.Errorf("GetDesc1: HRESULT %#x", hr)
		}
		if desc.flags&dxgiAdapterFlagSoftware != 0 {
			continue
		}
		adapters = append(adapters, displayAdapter{
			luid: uint64(uint32(desc.luid.HighPart))<<32 | uint64(desc.luid.LowPart),
			name: windows.UTF16ToString(desc.description[:]),
		})
	}
	return adapters, nil
}
