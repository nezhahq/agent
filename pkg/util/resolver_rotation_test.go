package util

import "testing"

func TestRangeRndEmptyAndRotation(t *testing.T) {
	for range RangeRnd([]string{}) {
		t.Fatal("unexpected endpoint")
	}
	items := []string{"first", "second", "third"}
	starts := map[int]bool{}
	for range 12 {
		seen := map[int]bool{}
		for index, value := range RangeRnd(items) {
			if len(seen) == 0 {
				starts[index] = true
			}
			if seen[index] || value != items[index] {
				t.Fatal("invalid traversal")
			}
			seen[index] = true
		}
		if len(seen) != len(items) {
			t.Fatal("missing endpoint")
		}
	}
	if len(starts) < 2 {
		t.Fatal("resolver start tied to wall clock")
	}
}
