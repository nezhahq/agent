package gpu

import (
	"math"
	"strconv"
	"strings"
)

// Windows exposes the same adapter LUID in DXGI and GPU Engine counters.
// Neither the model name nor the order of PDH instances identifies a card.
type displayAdapter struct {
	luid uint64
	name string
}

type engineCounter struct {
	instance    string
	utilization float64
}

type engineID struct {
	adapter          uint64
	physical, engine uint32
}

func parseEngineID(instance string) (engineID, bool) {
	// pid_123_luid_0x00000000_0x00012345_phys_0_eng_1_engtype_3D
	_, suffix, ok := strings.Cut(instance, "_luid_")
	if !ok {
		return engineID{}, false
	}
	parts := strings.SplitN(suffix, "_", 8)
	if len(parts) != 8 || parts[2] != "phys" || parts[4] != "eng" || parts[6] != "engtype" || parts[7] == "" {
		return engineID{}, false
	}
	high, errHigh := strconv.ParseUint(strings.TrimPrefix(parts[0], "0x"), 16, 32)
	low, errLow := strconv.ParseUint(strings.TrimPrefix(parts[1], "0x"), 16, 32)
	physical, errPhysical := strconv.ParseUint(parts[3], 10, 32)
	engine, errEngine := strconv.ParseUint(parts[5], 10, 32)
	if errHigh != nil || errLow != nil || errPhysical != nil || errEngine != nil {
		return engineID{}, false
	}
	return engineID{high<<32 | low, uint32(physical), uint32(engine)}, true
}

// Processes share an engine, but different engines can run concurrently.
// Report the busiest engine per adapter, retaining idle adapters in host order.
func adapterUtilization(adapters []displayAdapter, counters []engineCounter) []float64 {
	totals := make(map[engineID]float64)
	busiest := make(map[uint64]float64)
	for _, counter := range counters {
		id, ok := parseEngineID(counter.instance)
		if !ok || !(counter.utilization > 0) || math.IsInf(counter.utilization, 0) {
			continue
		}
		totals[id] += counter.utilization
		busiest[id.adapter] = max(busiest[id.adapter], min(100, totals[id]))
	}
	result := make([]float64, len(adapters))
	for index, adapter := range adapters {
		result[index] = busiest[adapter.luid]
	}
	return result
}
