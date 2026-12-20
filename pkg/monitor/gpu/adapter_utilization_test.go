package gpu

import (
	"math"
	"slices"
	"sync"
	"testing"
)

func TestAdapterUtilization(t *testing.T) {
	cards := []displayAdapter{{0xffffffff000000af, "GPU"}, {0xaf, "GPU"}, {1, "idle"}}
	samples := []engineCounter{
		{"pid_9_luid_0x00000000_0x000000af_phys_0_eng_0_engtype_3D", 37.25},
		{"pid_7_luid_0xffffffff_0x000000af_phys_0_eng_1_engtype_Compute_0", 80},
		{"pid_2_luid_0x00000000_0x000000AF_phys_0_eng_0_engtype_3D", 10},
		{"pid_8_luid_0x00000000_0x000000af_phys_0_eng_1_engtype_Copy", 40},
		{"pid_9_luid_0x00000000_0x000000af_phys_1_eng_0_engtype_3D", 25},
		{"pid_4_luid_0xffffffff_0x000000af_phys_0_eng_1_engtype_Compute_0", 30},
		{"pid_8_luid_0x00000000_0x00000002_phys_0_eng_1_engtype_Copy", 75},
	}
	check := func(counters []engineCounter, want []float64) {
		t.Helper()
		if got := adapterUtilization(cards, counters); !slices.Equal(got, want) {
			t.Errorf("utilization %v, want %v", got, want)
		}
	}
	check(nil, []float64{0, 0, 0})
	check(samples, []float64{100, 47.25, 0})
	slices.Reverse(samples)
	check(samples, []float64{100, 47.25, 0})
	if got := adapterUtilization(nil, samples); len(got) != 0 {
		t.Errorf("no adapters: %v", got)
	}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() { check(samples, []float64{100, 47.25, 0}); check(samples[:2], []float64{30, 0, 0}) })
	}
	group.Wait()
}

func TestIgnoreInvalidEngineCounters(t *testing.T) {
	for _, bad := range []string{"", "pid_1_luid_0x0", "pid_1_luid_0xz_0x1_phys_0_eng_0_engtype_3D", "pid_1_luid_0x0_0x100000001_phys_0_eng_0_engtype_3D", "pid_1_luid_0x0_0x1_phys_-1_eng_0_engtype_3D", "pid_1_luid_0x0_0x1_phys_0_eng_x_engtype_3D"} {
		if _, ok := parseEngineID(bad); ok {
			t.Errorf("accepted invalid instance %q", bad)
		}
	}
	const instance = "pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D"
	counters := []engineCounter{{instance, 1.5}, {instance, 0}, {instance, -1}, {instance, math.NaN()}, {instance, math.Inf(1)}, {"", 100}}
	if got := adapterUtilization([]displayAdapter{{1, "GPU"}}, counters); !slices.Equal(got, []float64{1.5}) {
		t.Fatalf("invalid samples changed measurement: %v", got)
	}
}
