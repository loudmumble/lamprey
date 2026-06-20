// Package pipeline provides a small, generic worker-pool that maps a function
// over a slice in parallel while preserving input order. It underpins Lamprey's
// concurrent analysis path; the mapping function must be safe for concurrent use.
package pipeline

import (
	"runtime"
	"sync"
)

// Workers returns a sensible default worker count.
func Workers(n int) int {
	if n > 0 {
		return n
	}
	if c := runtime.NumCPU(); c > 0 {
		return c
	}
	return 1
}

// OrderedMap applies fn to each element of in using `workers` goroutines and
// returns results in the same order as the input. fn must be concurrency-safe.
func OrderedMap[T any, R any](in []T, workers int, fn func(T) R) []R {
	out := make([]R, len(in))
	if len(in) == 0 {
		return out
	}
	workers = Workers(workers)
	if workers > len(in) {
		workers = len(in)
	}
	if workers == 1 {
		for i, v := range in {
			out[i] = fn(v)
		}
		return out
	}

	idx := make(chan int, len(in))
	for i := range in {
		idx <- i
	}
	close(idx)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := range idx {
				out[i] = fn(in[i]) // each goroutine writes a disjoint index
			}
		}()
	}
	wg.Wait()
	return out
}
