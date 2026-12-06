package mlanomaly

import (
	"math"
	"testing"
)

func TestIsolationForestRaggedAndNaNSafe(t *testing.T) {
	// Empty feature rows must not panic
	f0 := Train([][]float64{{}}, 10, 10, 1)
	if s := f0.Score([]float64{1}); s != 0 {
		t.Errorf("expected 0 for empty forest, got %v", s)
	}

	// Ragged / NaN rows must not panic
	data := [][]float64{
		{1, 2},
		{1},
		{math.NaN(), 2},
		{1.1, 2.1},
		{100, 200},
	}
	f := Train(data, 20, 4, 42)
	if s := f.Score([]float64{1}); s != 0 {
		t.Errorf("expected 0 for short vector, got %v", s)
	}
	if s := f.Score([]float64{math.NaN(), 1}); s != 0 {
		t.Errorf("expected 0 for NaN vector, got %v", s)
	}
	if s := f.Score([]float64{100, 200}); s <= 0 {
		t.Errorf("expected positive anomaly score for outlier, got %v", s)
	}
}
