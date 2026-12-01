//go:build legacywinxp

package load

import (
	"context"

	psLoad "github.com/shirou/gopsutil/v4/load"
)

// gopsutil 的 Windows load.AvgWithContext 会启动后台 goroutine 调用
// pdh.dll!PdhAddEnglishCounterW，该导出在 Server 2003/2008 上不存在且会
// 异步 panic（无法被 tryStat 的 recover 捕获）。legacy 构建不启动它，
// 直接返回零负载值，避免 agent 退出。
func GetState(context.Context) (*psLoad.AvgStat, error) {
	return &psLoad.AvgStat{}, nil
}
