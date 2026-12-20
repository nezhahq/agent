package gpu

import (
	"testing"
	"unsafe"
)

func TestWindowsGPUProbeLayout(t *testing.T) {
	var item PDH_FMT_COUNTERVALUE_ITEM_DOUBLE
	if unsafe.Offsetof(item.FmtValue) != 8 || unsafe.Offsetof(item.FmtValue.DoubleValue) != 8 || unsafe.Sizeof(item) != 24 {
		t.Fatal("invalid PDH_FMT_COUNTERVALUE_ITEM_W layout")
	}
	var desc adapterDescription
	if unsafe.Offsetof(desc.luid) != 272+3*unsafe.Sizeof(uintptr(0)) || unsafe.Offsetof(desc.flags) != unsafe.Offsetof(desc.luid)+8 {
		t.Fatal("invalid DXGI_ADAPTER_DESC1 layout")
	}
	if err := pdhOpenQuery.Find(); err != nil {
		t.Fatal(err)
	}
	adapters, err := displayAdapters()
	if err != nil {
		t.Fatal(err)
	}
	for _, adapter := range adapters {
		if adapter.name == "" {
			t.Errorf("adapter %#x has an empty description", adapter.luid)
		}
	}
}
