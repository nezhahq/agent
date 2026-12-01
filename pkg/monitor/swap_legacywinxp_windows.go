//go:build legacywinxp

package monitor

import (
	"unsafe"

	"github.com/shirou/gopsutil/v4/mem"
	"golang.org/x/sys/windows"
)

// Server 2003 的 pdh.dll 没有 PdhAddEnglishCounterW，gopsutil 的
// mem.SwapMemory 会因此 panic。GlobalMemoryStatusEx 从 Windows 2000 起可用，
// 这里用它算出与 gopsutil 语义接近的交换空间总量/用量。
var procLegacyGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

type legacyMemoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func init() {
	swapMemoryProbe = legacySwapMemory
}

func legacySwapMemory() (*mem.SwapMemoryStat, error) {
	if err := procLegacyGlobalMemoryStatusEx.Find(); err != nil {
		return nil, err
	}

	var status legacyMemoryStatusEx
	status.Length = uint32(unsafe.Sizeof(status))
	ret, _, err := procLegacyGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if ret == 0 {
		return nil, err
	}

	total := subUint64(status.TotalPageFile, status.TotalPhys)
	commitUsed := subUint64(status.TotalPageFile, status.AvailPageFile)
	physUsed := subUint64(status.TotalPhys, status.AvailPhys)
	used := subUint64(commitUsed, physUsed)
	if used > total {
		used = total
	}
	free := total - used

	var usedPercent float64
	if total > 0 {
		usedPercent = float64(used) / float64(total) * 100
	}

	return &mem.SwapMemoryStat{
		Total:       total,
		Used:        used,
		Free:        free,
		UsedPercent: usedPercent,
	}, nil
}

func subUint64(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return 0
}
