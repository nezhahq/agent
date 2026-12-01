//go:build legacywinxp

package cpu

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	psCpu "github.com/shirou/gopsutil/v4/cpu"
	"golang.org/x/sys/windows/registry"
)

type CPUHostType string

const CPUHostKey CPUHostType = "cpu"

// GetHost 在 Server 2003/2008 上不能调用 gopsutil 的 InfoWithContext：
// 它无条件使用 kernel32!GetLogicalProcessorInformationEx，而该导出从
// Windows 7 / Server 2008 R2 才存在，缺失时 x/sys/windows.LazyProc 会直接 panic。
// 这里用注册表和 runtime.NumCPU 提供等价的 CPU 型号信息。
func GetHost(ctx context.Context) ([]string, error) {
	var cpuType string
	if t, ok := ctx.Value(CPUHostKey).(string); ok {
		cpuType = t
	}

	return []string{fmt.Sprintf("%s %d %s Core", legacyProcessorName(), legacyLogicalProcessorCount(), cpuType)}, nil
}

func GetState(ctx context.Context) ([]float64, error) {
	cp, err := psCpu.PercentWithContext(ctx, 0, false)
	if err != nil {
		return nil, err
	}

	return cp, nil
}

func legacyProcessorName() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE)
	if err != nil {
		return "Unknown CPU"
	}
	defer key.Close()

	for _, name := range []string{"ProcessorNameString", "Identifier"} {
		value, _, err := key.GetStringValue(name)
		if err != nil {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) > 0 {
			return strings.Join(fields, " ")
		}
	}
	return "Unknown CPU"
}

func legacyLogicalProcessorCount() int {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor`, registry.ENUMERATE_SUB_KEYS)
	if err == nil {
		defer key.Close()
		names, err := key.ReadSubKeyNames(-1)
		if err == nil && len(names) > 0 {
			return len(names)
		}
	}
	if n := runtime.NumCPU(); n > 0 {
		return n
	}
	return 1
}
