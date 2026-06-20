package pipeline

import (
	"sync/atomic"
	"testing"
)

func TestOrderedMapPreservesOrder(t *testing.T) {
	in := make([]int, 1000)
	for i := range in {
		in[i] = i
	}
	out := OrderedMap(in, 8, func(x int) int { return x * 2 })
	for i := range out {
		if out[i] != i*2 {
			t.Fatalf("order/result wrong at %d: got %d want %d", i, out[i], i*2)
		}
	}
}

func TestOrderedMapEmpty(t *testing.T) {
	if out := OrderedMap([]int{}, 4, func(x int) int { return x }); len(out) != 0 {
		t.Errorf("expected empty, got %d", len(out))
	}
}

func TestOrderedMapSingleWorker(t *testing.T) {
	out := OrderedMap([]int{1, 2, 3}, 1, func(x int) int { return x + 1 })
	if out[0] != 2 || out[1] != 3 || out[2] != 4 {
		t.Errorf("single-worker wrong: %v", out)
	}
}

func TestOrderedMapAllExecutedOnce(t *testing.T) {
	var count int64
	in := make([]int, 500)
	OrderedMap(in, 16, func(x int) int {
		atomic.AddInt64(&count, 1)
		return x
	})
	if count != 500 {
		t.Errorf("expected 500 executions, got %d", count)
	}
}

func TestWorkersDefault(t *testing.T) {
	if Workers(0) < 1 {
		t.Error("default workers must be >= 1")
	}
	if Workers(5) != 5 {
		t.Error("explicit worker count should be honored")
	}
}
